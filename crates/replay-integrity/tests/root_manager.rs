//! Tests of the root manager's module install arguments: the zip path is a file name, and its
//! bytes reach the root manager as they are, also when the name is not UTF-8.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

use replay_integrity::RootManager;

#[test]
fn install_arguments_keep_the_zip_path_as_it_is() {
    // `/download` followed by the byte 0xFF, which is not valid UTF-8 on its own: a lossy
    // conversion on the way would replace it with the replacement character.
    let zip = OsString::from_vec(vec![b'/', b'd', b'o', b'w', b'n', b'l', b'o', b'a', b'd', 0xFF]);
    assert_eq!(RootManager::Magisk.install_arguments(zip.as_os_str()), vec![OsString::from("--install-module"), zip.clone()]);
    for manager in [RootManager::KernelSU, RootManager::APatch] {
        assert_eq!(manager.install_arguments(zip.as_os_str()), vec![OsString::from("module"), OsString::from("install"), zip.clone()]);
    }
}
