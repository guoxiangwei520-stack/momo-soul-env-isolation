package com.local.enviso

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.Build
import android.os.Debug
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.OutputStream

object RootHider {

    private const val TAG = "[env-iso]"

    /** 常见 su 二进制路径 */
    private val SU_PATHS = arrayOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/sbin/su", "/vendor/bin/su", "/data/local/su",
        "/data/local/bin/su", "/data/local/xbin/su", "/system/bin/.ext/.su",
        "/system/usr/we-need-root/su-backup", "/system/xbin/mu", "/debug_ramdisk/su"
    )

    /** 路径关键字：命中即视为 root / 框架痕迹 */
    private val BAD_KEYWORDS = arrayOf(
        "magisk", "zygisk", "riru", "lsposed", "edxposed", "xposed",
        "supersu", "superuser", "kingroot", "busybox", "kernelsu", "ksud"
    )

    /** Root / 框架管理器的包名 */
    private val BAD_PKGS: MutableSet<String> = HashSet(
        listOf(
            "com.topjohnwu.magisk", "me.weishu.kernelsu", "com.rifsxd.ksunext",
            "com.bmax.app", "eu.chainfire.supersu", "com.koushikdutta.superuser",
            "com.noshufou.android.su", "com.noshufou.android.su.elite",
            "com.kingroot.kinguser", "com.kingo.root", "com.smedialink.oneclickroot",
            "com.zhiqupk.root.global", "com.alephzain.framaroot",
            "com.joeykrim.rootcheck", "org.lsposed.manager",
            "de.robv.android.xposed.installer", "io.github.lsposed.manager"
        )
    )

    fun install(lpparam: XC_LoadPackage.LoadPackageParam) {
        guard("Build.TAGS") {
            XposedHelpers.setStaticObjectField(Build::class.java, "TAGS", "release-keys")
            XposedHelpers.setStaticObjectField(Build::class.java, "TYPE", "user")
        }
        hookSystemProperties(lpparam)
        hookFileExists()
        hookFileStat()
        hookFileStreams()
        hookExec()
        hookPackageManager(lpparam)
        hookStackTraces()
        hookDebug()
    }

    // ---------------- 属性 ----------------

    private fun hookSystemProperties(lpparam: XC_LoadPackage.LoadPackageParam) {
        val fake = mapOf(
            "ro.build.tags" to "release-keys",
            "ro.build.type" to "user",
            "ro.debuggable" to "0",
            "ro.secure" to "1",
            "ro.adb.secure" to "1",
            "service.adb.root" to "0",
            "init.svc.adbd" to "stopped",
            "ro.boot.verifiedbootstate" to "green",
            "ro.boot.flash.locked" to "1",
            "ro.crypto.state" to "encrypted"
        )

        guard("SystemProperties.get") {
            XposedHelpers.findAndHookMethod(
                "android.os.SystemProperties", lpparam.classLoader,
                "get", String::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val k = param.args.getOrNull(0) as? String ?: return
                        val v = fake[k]
                        if (v != null) param.result = v
                    }
                })
        }
        guard("SystemProperties.get(def)") {
            XposedHelpers.findAndHookMethod(
                "android.os.SystemProperties", lpparam.classLoader,
                "get", String::class.java, String::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val k = param.args.getOrNull(0) as? String ?: return
                        val v = fake[k]
                        if (v != null) param.result = v
                    }
                })
        }
    }

    // ---------------- 文件存在性 ----------------

    private fun isBadPath(p: String?): Boolean {
        if (p == null || p.isEmpty()) return false
        val s = p.lowercase()
        for (x in SU_PATHS) if (s == x) return true
        for (x in BAD_KEYWORDS) if (s.contains(x)) return true
        return s.endsWith("/su") || s.endsWith("/su/")
    }

    private fun hookFileExists() {
        guard("File.exists") {
            XposedHelpers.findAndHookMethod(
                File::class.java, "exists",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val f = param.thisObject as? File ?: return
                        if (isBadPath(f.absolutePath)) param.result = false
                    }
                })
        }
    }

    private fun hookFileStat() {
        val methods = arrayOf("length", "isFile", "canRead", "canExecute")
        for (m in methods) {
            guard("File." + m) {
                XposedHelpers.findAndHookMethod(
                    File::class.java, m,
                    object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            val f = param.thisObject as? File ?: return
                            if (!isBadPath(f.absolutePath)) return
                            param.result = if (m == "length") 0L else false
                        }
                    })
            }
        }
    }

    // ---------------- 文件读取（/proc 净化 + su 文件伪装） ----------------

    private fun hookFileStreams() {
        val ctor = object : XC_MethodHook() {
            override fun beforeHookedMethod(param: MethodHookParam) {
                if (ProcSanitizer.isInternal()) return
                val a0 = param.args.getOrNull(0) ?: return
                val p = a0.toString()
                if (isBadPath(p)) {
                    param.args[0] = if (a0 is File) File("/dev/null") else "/dev/null"
                    return
                }
                val rep = ProcSanitizer.replace(p) ?: return
                param.args[0] = if (a0 is File) File(rep) else rep
            }
        }
        guard("FileInputStream(String)") {
            XposedHelpers.findAndHookConstructor(FileInputStream::class.java, String::class.java, ctor)
        }
        guard("FileInputStream(File)") {
            XposedHelpers.findAndHookConstructor(FileInputStream::class.java, File::class.java, ctor)
        }
        guard("FileReader(String)") {
            XposedHelpers.findAndHookConstructor(java.io.FileReader::class.java, String::class.java, ctor)
        }
        guard("FileReader(File)") {
            XposedHelpers.findAndHookConstructor(java.io.FileReader::class.java, File::class.java, ctor)
        }
        guard("RandomAccessFile") {
            XposedHelpers.findAndHookConstructor(
                java.io.RandomAccessFile::class.java, File::class.java, String::class.java,
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        val f = param.args.getOrNull(0) as? File ?: return
                        if (isBadPath(f.absolutePath)) param.args[0] = File("/dev/null")
                    }
                })
        }
    }

    // ---------------- 命令执行 ----------------

    private fun execSigs(): List<Array<Any>> = listOf(
        arrayOf<Any>(String::class.java),
        arrayOf<Any>(String::class.java, Array<String>::class.java),
        arrayOf<Any>(Array<String>::class.java),
        arrayOf<Any>(Array<String>::class.java, Array<String>::class.java)
    )

    private fun looksLikeRootCmd(cmd: String?): Boolean {
        if (cmd == null || cmd.isEmpty()) return false
        val s = cmd.lowercase()
        if (s.contains("magisk") || s.contains("ksud") || s.contains("supersu")) return true
        if (s.contains("which su") || s.contains("command -v su")) return true
        return s == "su" || s.startsWith("su ") || s.contains("/su ") || s.contains("/su\"")
    }

    private fun hookExec() {
        for (sig in execSigs()) {
            guard("Runtime.exec(" + sig.size + ")") {
                val hook = object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        val a = param.args.getOrNull(0)
                        val cmd = when (a) {
                            is String -> a
                            is Array<*> -> a.joinToString(" ")
                            else -> null
                        }
                        if (looksLikeRootCmd(cmd)) param.result = FakeProcess()
                    }
                }
                val all: Array<Any> = sig + arrayOf<Any>(hook)
                XposedHelpers.findAndHookMethod(Runtime::class.java, "exec", *all)
            }
        }
        guard("ProcessBuilder.start") {
            XposedHelpers.findAndHookMethod(
                ProcessBuilder::class.java, "start",
                object : XC_MethodHook() {
                    override fun beforeHookedMethod(param: MethodHookParam) {
                        val pb = param.thisObject as? ProcessBuilder ?: return
                        for (c in pb.command()) {
                            if (looksLikeRootCmd(c)) {
                                param.result = FakeProcess()
                                return
                            }
                        }
                    }
                })
        }
    }

    /** 假的进程：没有任何输出、退出码 1（等同于「没有 root / 执行失败」） */
    private class FakeProcess : Process() {
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun waitFor(): Int = 1
        override fun exitValue(): Int = 1
        override fun destroy() {}
        override fun isAlive(): Boolean = false
    }

    // ---------------- 包管理器 ----------------

    private fun hookPackageManager(lpparam: XC_LoadPackage.LoadPackageParam) {
        val classes = listOf(
            "android.app.ApplicationPackageManager",
            "android.content.pm.ApplicationPackageManager"
        )
        for (cls in classes) {
            guard(cls + ".getPackageInfo") {
                XposedHelpers.findAndHookMethod(
                    cls, lpparam.classLoader, "getPackageInfo",
                    String::class.java, Int::class.javaPrimitiveType,
                    object : XC_MethodHook() {
                        override fun beforeHookedMethod(param: MethodHookParam) {
                            val n = param.args.getOrNull(0) as? String ?: return
                            if (BAD_PKGS.contains(n)) throw NameNotFound(n)
                        }
                    })
            }
            guard(cls + ".getInstalledPackages") {
                XposedHelpers.findAndHookMethod(
                    cls, lpparam.classLoader, "getInstalledPackages",
                    Int::class.javaPrimitiveType,
                    object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            val list = param.result as? List<*> ?: return
                            val out = ArrayList<Any>()
                            for (o in list) {
                                val pn = (o as? PackageInfo)?.packageName
                                if (pn == null || !BAD_PKGS.contains(pn)) out.add(o as Any)
                            }
                            param.result = out
                        }
                    })
            }
            guard(cls + ".getInstalledApplications") {
                XposedHelpers.findAndHookMethod(
                    cls, lpparam.classLoader, "getInstalledApplications",
                    Int::class.javaPrimitiveType,
                    object : XC_MethodHook() {
                        override fun afterHookedMethod(param: MethodHookParam) {
                            val list = param.result as? List<*> ?: return
                            val out = ArrayList<Any>()
                            for (o in list) {
                                val pn = (o as? ApplicationInfo)?.packageName
                                if (pn == null || !BAD_PKGS.contains(pn)) out.add(o as Any)
                            }
                            param.result = out
                        }
                    })
            }
        }
    }

    private class NameNotFound(name: String) :
        android.content.pm.PackageManager.NameNotFoundException(name)

    // ---------------- 栈帧 / 调试 ----------------

    private val FRAME_BAD = arrayOf(
        "de.robv.android.xposed", "org.lsposed", "io.github.lsposed",
        "com.local.enviso", "com.elderdrivers.riru"
    )

    private fun hookStackTraces() {
        guard("Throwable.getStackTrace") {
            XposedHelpers.findAndHookMethod(
                Throwable::class.java, "getStackTrace",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val arr = param.result as? Array<*> ?: return
                        val kept = ArrayList<StackTraceElement>(arr.size)
                        for (o in arr) {
                            val e = o as? StackTraceElement ?: continue
                            var bad = false
                            for (b in FRAME_BAD) {
                                if (e.className.startsWith(b)) {
                                    bad = true
                                    break
                                }
                            }
                            if (!bad) kept.add(e)
                        }
                        if (kept.size != arr.size) {
                            param.result = kept.toTypedArray()
                        }
                    }
                })
        }
    }

    private fun hookDebug() {
        guard("Debug.isDebuggerConnected") {
            XposedHelpers.findAndHookMethod(
                Debug::class.java, "isDebuggerConnected",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        param.result = false
                    }
                })
        }
        guard("Debug.waitingForDebugger") {
            XposedHelpers.findAndHookMethod(
                Debug::class.java, "waitingForDebugger",
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        param.result = false
                    }
                })
        }
    }

    // ---------------- 工具 ----------------

    private inline fun guard(what: String, block: () -> Unit) {
        try {
            block()
        } catch (t: Throwable) {
            XposedBridge.log(TAG + " skip " + what + ": " + t.message)
        }
    }
}
