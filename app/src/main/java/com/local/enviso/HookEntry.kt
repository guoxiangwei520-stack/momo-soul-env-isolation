package com.local.enviso

import android.app.Application
import android.content.Context
import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * 入口：只在陌陌 / Soul 的进程里生效，其它 App 完全不受影响。
 * 保留机型 (Build.MODEL/DEVICE/MANUFACTURER)、ABI (SUPPORTED_ABIS)、
 * 系统版本与运行兼容信息不动，仅隐藏 Root / Xposed 相关痕迹。
 */
class HookEntry : IXposedHookLoadPackage {

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        val pkg = lpparam.packageName
        if (pkg != PKG_MOMO && pkg != PKG_SOUL) return
        if (lpparam.processName != pkg && !lpparam.processName.startsWith("$pkg:")) return

        XposedBridge.log("[env-iso] inject -> " + lpparam.processName)

        // 拿到 Application Context，用于生成 /proc 净化副本
        try {
            XposedHelpers.findAndHookMethod(
                Application::class.java, "attach", Context::class.java,
                object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val c = param.args.getOrNull(0) as? Context
                        if (c != null) ProcSanitizer.bind(c)
                    }
                })
        } catch (t: Throwable) {
            XposedBridge.log("[env-iso] attach hook failed: " + t.message)
        }

        RootHider.install(lpparam)
    }

    companion object {
        const val PKG_MOMO = "com.immomo.momo"
        const val PKG_SOUL = "cn.soulapp.android"
    }
}
