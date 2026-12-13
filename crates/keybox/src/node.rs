use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use crate::KeyboxError;

/// An XML element with its attributes, its child elements and its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
    pub text: String,
}

impl Node {
    /// How deeply elements may nest. A keybox nests five levels deep; the tree is dropped,
    /// compared and cloned recursively, so a document nested without bound (a hostile download)
    /// would overflow the stack instead of failing.
    pub const MAX_DEPTH: usize = 64;

    /// Parses a well-formed document and returns its root element. Document type
    /// declarations are refused, so that no external entity can be referenced, and so are
    /// elements nested deeper than `MAX_DEPTH`.
    ///
    /// The reader does not check every rule of well-formedness, and a keystore daemon that
    /// parses strictly reads no key from a document that breaks one, so these are checked here
    /// (XML 1.0): every character is one XML allows (2.2), also through a character reference
    /// (4.1); names are XML names (2.3); an attribute value holds no `<` (2.3, `AttValue`);
    /// references are in the content of an element (3.1); and an XML declaration comes first,
    /// if at all (2.8).
    pub fn parse(source: &str) -> Result<Node, KeyboxError> {
        if let Some(character) = source.chars().find(|character| !Node::is_xml_char(*character)) {
            return Err(KeyboxError::Syntax(format!("the character U+{:04X} is not allowed in XML", u32::from(character))));
        }
        let mut reader = Reader::from_str(source);
        let config = reader.config_mut();
        config.check_end_names = true;
        config.check_comments = true;
        let mut stack: Vec<Node> = Vec::new();
        let mut root: Option<Node> = None;
        let mut first = true;
        loop {
            let event = reader.read_event().map_err(|error| KeyboxError::Syntax(format!("{error} at {}", reader.error_position())))?;
            // A byte order mark is not part of the document (4.3.3); the declaration must
            // follow it at once, without even white space before it.
            let at_start = first && source.trim_start_matches('\u{feff}').starts_with("<?xml");
            first = false;
            match event {
                Event::Start(tag) | Event::Empty(tag) if root.is_some() && stack.is_empty() => {
                    return Err(KeyboxError::Syntax(format!("a second root element <{}>", tag.name().as_ref())));
                }
                Event::Start(_) if stack.len() >= Node::MAX_DEPTH => {
                    return Err(KeyboxError::Syntax(format!("elements nested deeper than {} levels", Node::MAX_DEPTH)));
                }
                Event::Start(tag) => stack.push(Node::open(&tag)?),
                Event::Empty(tag) => Node::attach(Node::open(&tag)?, &mut stack, &mut root),
                Event::End(_) => {
                    let node = stack.pop().ok_or_else(|| KeyboxError::Syntax("an unexpected end tag".to_string()))?;
                    Node::attach(node, &mut stack, &mut root);
                }
                Event::Text(text) => {
                    let content = text.xml_content(XmlVersion::Implicit1_0);
                    match stack.last_mut() {
                        Some(node) => node.text.push_str(&content),
                        None if content.trim().is_empty() => {}
                        None => return Err(KeyboxError::Syntax("text outside of the root element".to_string())),
                    }
                }
                Event::CData(data) => match stack.last_mut() {
                    Some(node) => node.text.push_str(&data.xml_content(XmlVersion::Implicit1_0)),
                    None => return Err(KeyboxError::Syntax("CDATA outside of the root element".to_string())),
                },
                Event::GeneralRef(_) if stack.is_empty() => {
                    return Err(KeyboxError::Syntax("a reference outside of the root element".to_string()));
                }
                Event::GeneralRef(reference) => {
                    let resolved = match reference.resolve_char_ref() {
                        Ok(Some(character)) if Node::is_xml_char(character) => character.to_string(),
                        Ok(Some(character)) => {
                            return Err(KeyboxError::Syntax(format!("a reference to U+{:04X}, which XML does not allow", u32::from(character))));
                        }
                        Ok(None) => {
                            let name: &str = &reference;
                            resolve_predefined_entity(name).map(str::to_string).ok_or_else(|| KeyboxError::Syntax(format!("an unknown entity &{name};")))?
                        }
                        Err(error) => return Err(KeyboxError::Syntax(error.to_string())),
                    };
                    if let Some(node) = stack.last_mut() {
                        node.text.push_str(&resolved);
                    }
                }
                Event::DocType(_) => return Err(KeyboxError::Syntax("DOCTYPE declarations are not allowed".to_string())),
                Event::Decl(_) if !at_start => return Err(KeyboxError::Syntax("an XML declaration that is not at the start".to_string())),
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
                Event::Eof => break,
            }
        }
        if !stack.is_empty() {
            return Err(KeyboxError::Syntax("the document ends inside an element".to_string()));
        }
        root.ok_or_else(|| KeyboxError::Syntax("the document has no root element".to_string()))
    }

    fn open(tag: &BytesStart) -> Result<Node, KeyboxError> {
        let name = Node::name(tag.name().as_ref())?;
        let mut attributes: Vec<(String, String)> = Vec::new();
        for attribute in tag.attributes() {
            let attribute = attribute.map_err(|error| KeyboxError::Syntax(format!("an invalid attribute in <{name}>: {error}")))?;
            let key = Node::name(attribute.key.as_ref())?;
            if attribute.value.contains('<') {
                return Err(KeyboxError::Syntax(format!("a < in the value of {key} in <{name}>")));
            }
            let value =
                attribute.normalized_value(XmlVersion::Implicit1_0).map_err(|error| KeyboxError::Syntax(format!("an invalid value of {key}: {error}")))?;
            if attributes.iter().any(|(existing, _)| *existing == key) {
                return Err(KeyboxError::Syntax(format!("a duplicate attribute {key} in <{name}>")));
            }
            attributes.push((key, value.into_owned()));
        }
        Ok(Node { name, attributes, children: Vec::new(), text: String::new() })
    }

    /// `name` as an owned name, when it is an XML name (`Name`, XML 1.0 2.3).
    fn name(name: &str) -> Result<String, KeyboxError> {
        let mut characters = name.chars();
        let valid = characters.next().is_some_and(Node::is_name_start_char) && characters.all(Node::is_name_char);
        if valid { Ok(name.to_string()) } else { Err(KeyboxError::Syntax(format!("{name:?} is not an XML name"))) }
    }

    /// Whether XML 1.0 allows `character` in a document (`Char`, 2.2).
    pub fn is_xml_char(character: char) -> bool {
        matches!(character, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
    }

    /// Whether `character` may begin an XML name (`NameStartChar`, XML 1.0 2.3).
    pub fn is_name_start_char(character: char) -> bool {
        matches!(character,
            ':' | 'A'..='Z' | '_' | 'a'..='z' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}'
            | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
            | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
    }

    /// Whether `character` may follow the first character of an XML name (`NameChar`, XML 1.0 2.3).
    pub fn is_name_char(character: char) -> bool {
        Node::is_name_start_char(character) || matches!(character, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
    }

    fn attach(node: Node, stack: &mut [Node], root: &mut Option<Node>) {
        match stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => *root = Some(node),
        }
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |child| child.name == name)
    }

    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name == name)
    }
}
