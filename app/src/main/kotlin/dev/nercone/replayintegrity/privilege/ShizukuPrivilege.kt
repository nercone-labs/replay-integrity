package dev.nercone.replayintegrity.privilege

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import rikka.sui.Sui

/**
 * Runs commands through Shizuku or Sui (which provides the Shizuku interface from a root
 * manager). Commands run in `CommandService`, a user service started by Shizuku, as the user
 * Shizuku runs as: root when Shizuku was started with root, or Sui; shell when it was started
 * through ADB, which cannot act as root.
 */
class ShizukuPrivilege(val context: Context) : Privilege {
    val mutex = Mutex()
    /** Written by Shizuku's callback on the main thread too, so it is read from any thread. */
    @Volatile
    var service: ICommandService? = null
    /** The connection [service] is bound with, so that a failed call can release it too. */
    @Volatile
    var connection: ServiceConnection? = null

    override val kind: Privilege.Kind
        get() = if (isSui) Privilege.Kind.SUI else Privilege.Kind.SHIZUKU

    val arguments = Shizuku.UserServiceArgs(ComponentName(context.packageName, CommandService::class.java.name))
        .daemon(false)
        .processNameSuffix(PROCESS_SUFFIX)
        .version(SERVICE_VERSION)

    /**
     * Shizuku can stop between two of its calls, and its calls then throw; a status read while
     * it stops is that it does not run.
     */
    override suspend fun status(): PrivilegeStatus = try {
        read()
    } catch (_: RuntimeException) {
        PrivilegeStatus.Unavailable(if (isInstalled()) PrivilegeStatus.Reason.NOT_RUNNING else PrivilegeStatus.Reason.NOT_INSTALLED)
    }

    fun read(): PrivilegeStatus {
        if (!Shizuku.pingBinder()) {
            return PrivilegeStatus.Unavailable(if (isInstalled()) PrivilegeStatus.Reason.NOT_RUNNING else PrivilegeStatus.Reason.NOT_INSTALLED)
        }
        if (Shizuku.isPreV11()) {
            return PrivilegeStatus.Unavailable(PrivilegeStatus.Reason.OUTDATED)
        }
        // Shizuku tells its user when this application attaches, so a Shizuku started through
        // ADB is known before the user is asked for a permission that would not help (-1: unknown yet).
        val attached = Shizuku.getUid()
        if (attached != -1 && attached != Privilege.REQUIRED_UID) return PrivilegeStatus.InsufficientUser(attached)
        if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
            return if (Shizuku.shouldShowRequestPermissionRationale()) {
                PrivilegeStatus.Unavailable(PrivilegeStatus.Reason.DENIED)
            } else {
                PrivilegeStatus.PermissionRequired
            }
        }
        val uid = Shizuku.getUid()
        return if (uid == Privilege.REQUIRED_UID) PrivilegeStatus.Available(uid) else PrivilegeStatus.InsufficientUser(uid)
    }

    /**
     * Asks the user to grant this application access to Shizuku, and returns the status afterwards.
     * The dialog of Shizuku can close without an answer, and Shizuku can stop meanwhile, so the
     * answer is awaited until Shizuku stops, or for `PERMISSION_TIMEOUT_MILLIS` at most.
     */
    override suspend fun requestPermission(): PrivilegeStatus {
        status().let { if (it != PrivilegeStatus.PermissionRequired) return it }
        val answered = CompletableDeferred<Unit>()
        val answer = Shizuku.OnRequestPermissionResultListener { requestCode, _ -> if (requestCode == REQUEST_CODE) answered.complete(Unit) }
        val dead = Shizuku.OnBinderDeadListener { answered.complete(Unit) }
        Shizuku.addRequestPermissionResultListener(answer)
        Shizuku.addBinderDeadListener(dead)
        try {
            val asked = try {
                Shizuku.requestPermission(REQUEST_CODE)
                true
            } catch (_: RuntimeException) {
                // Shizuku stopped before it could ask.
                false
            }
            if (asked) withTimeoutOrNull(PERMISSION_TIMEOUT_MILLIS) { answered.await() }
        } finally {
            Shizuku.removeRequestPermissionResultListener(answer)
            Shizuku.removeBinderDeadListener(dead)
        }
        return status()
    }

    /**
     * Waits until the Shizuku binder is received, for example right after boot, for
     * `timeoutMillis` at most. The listener is removed after the wait rather than from its own
     * callback: Shizuku calls a listener added while the binder is there before it adds it to its
     * list, and calls listeners on the main thread while it walks that list, so a listener that
     * removed itself would stay registered in the first case and break the walk in the second.
     */
    suspend fun awaitBinder(timeoutMillis: Long): Boolean {
        if (Shizuku.pingBinder()) return true
        val received = CompletableDeferred<Unit>()
        val listener = Shizuku.OnBinderReceivedListener { received.complete(Unit) }
        Shizuku.addBinderReceivedListenerSticky(listener)
        try {
            return withTimeoutOrNull(timeoutMillis) { received.await() } != null
        } finally {
            Shizuku.removeBinderReceivedListener(listener)
        }
    }

    override suspend fun execute(command: List<String>, timeoutMillis: Long): CommandResult {
        val service = connect()
        return withContext(Dispatchers.IO) {
            val result = try {
                service.execute(command.toTypedArray(), timeoutMillis)
            } catch (error: Exception) {
                // The call failed while the service may still run, so its connection is
                // released with Shizuku, as the connection of a service that never started
                // is; keeping it would leave Shizuku holding a connection no call uses, and
                // every later call would add another. On the main thread, as in `connect`.
                // Shizuku releases every connection of `arguments` at once, so only the
                // connection of the service that failed is released: another call may already
                // have replaced it with a working one.
                val failed = mutex.withLock {
                    if (this@ShizukuPrivilege.service !== service) return@withLock null
                    val failed = this@ShizukuPrivilege.connection
                    this@ShizukuPrivilege.connection = null
                    this@ShizukuPrivilege.service = null
                    failed
                }
                if (failed != null) {
                    withContext(NonCancellable + Dispatchers.Main) {
                        try {
                            Shizuku.unbindUserService(arguments, failed, false)
                        } catch (_: RuntimeException) {
                        }
                    }
                }
                throw PrivilegeException("the Shizuku service failed", error)
            }
            // `getInt` gives 0, a success, for a missing exit code: a result without one is a
            // failure of the service, not a success of the command.
            if (result == null || !result.containsKey(CommandService.EXIT_CODE)) throw PrivilegeException("the Shizuku service returned no exit code")
            CommandResult(
                result.getInt(CommandService.EXIT_CODE),
                result.getString(CommandService.STDOUT).orEmpty(),
                result.getString(CommandService.STDERR).orEmpty(),
            )
        }
    }

    suspend fun connect(): ICommandService = mutex.withLock {
        service?.takeIf { it.asBinder().pingBinder() }?.let { return it }
        if (status() !is PrivilegeStatus.Available) throw PrivilegeException("Shizuku is not available as root")
        val bound = CompletableDeferred<ICommandService>()
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                bound.complete(ICommandService.Stub.asInterface(binder))
            }

            override fun onServiceDisconnected(name: ComponentName) {
                // The callback of a connection that a later attempt replaced must not clear
                // the service of the connection that replaced it.
                if (this@ShizukuPrivilege.connection === this) {
                    this@ShizukuPrivilege.service = null
                    this@ShizukuPrivilege.connection = null
                }
            }
        }
        var connected: ICommandService? = null
        try {
            // On the main thread, where Shizuku walks its connections when it connects or dies:
            // its collections of them are not synchronized, so a worker adding one at that moment
            // would break the walk.
            withContext(Dispatchers.Main) {
                try {
                    Shizuku.bindUserService(arguments, connection)
                } catch (error: RuntimeException) {
                    throw PrivilegeException("Shizuku stopped", error)
                }
            }
            connected = withTimeoutOrNull(CONNECT_TIMEOUT_MILLIS) { bound.await() }
        } finally {
            // A connection that timed out, failed or was cancelled would otherwise stay
            // registered with Shizuku. Shizuku releases every connection of `arguments` at once,
            // so it is released before the lock is, and never clears the connection of a later
            // attempt; on the main thread, where Shizuku also walks its connections.
            if (connected == null) {
                withContext(NonCancellable + Dispatchers.Main) {
                    try {
                        Shizuku.unbindUserService(arguments, connection, false)
                    } catch (_: RuntimeException) {
                    }
                }
            }
        }
        val service = connected ?: throw PrivilegeException("the Shizuku service did not start")
        this.service = service
        this.connection = connection
        service
    }

    /** Whether a Shizuku binder may arrive: Sui is present, or the Shizuku application is installed. */
    fun mayStart(): Boolean = isSui || isInstalled()

    fun isInstalled(): Boolean = try {
        context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    companion object {
        const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
        const val REQUEST_CODE = 1
        const val PROCESS_SUFFIX = "engine"
        const val SERVICE_VERSION = 1
        const val CONNECT_TIMEOUT_MILLIS = 20_000L
        const val PERMISSION_TIMEOUT_MILLIS = 60_000L

        /** Whether Sui provides the Shizuku interface. Set once by `initialize`, read from any thread. */
        @Volatile
        var isSui = false

        /** Detects Sui; must run once at application start, before Shizuku is used. */
        fun initialize(context: Context) {
            isSui = Sui.init(context.packageName)
        }
    }
}
