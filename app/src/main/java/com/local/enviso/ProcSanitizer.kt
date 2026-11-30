package com.local.enviso

import android.content.Context
import de.robv.android.xposed.AndroidAppHelper
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * /proc 净化：把 /proc/self/maps、mounts、status 里能暴露 magisk / zygisk /
 * riru / lsposed / su 的行去掉，生成一份干净副本，读取时把路径换成副本。
 * 只在陌陌 / Soul 进程内生效，其它应用读到的仍是真实文件。
 */
object ProcSanitizer {

    private class Entry(val ts: Long, val path: String)

    @Volatile
    private var appCtx: Context? = null

    /** 防止自己的读取再次触发 hook */
    @Volatile
    private var internalRead = false

    private val cache = ConcurrentHashMap<String, Entry>()

    private val BAD = arrayOf(
        "magisk", "zygisk", "riru", "lsposed", "edxposed", "xposed",
        "supersu", "superuser", "kernelsu", "ksud", "/ksu", "busybox"
    )

    fun bind(ctx: Context) {
        appCtx = ctx
    }

    fun isInternal(): Boolean = internalRead

    /** 命中的 /proc 文件返回净化副本路径，否则 null */
    fun replace(path: String): String? {
        if (!isProcTarget(path)) return null
        val ctx = appCtx ?: AndroidAppHelper.currentApplication() ?: return null
        val now = System.currentTimeMillis()
        val hit = cache[path]
        if (hit != null && now - hit.ts < 800L) return hit.path
        return build(ctx, path, now)
    }

    private fun isProcTarget(p: String): Boolean {
        val pid = android.os.Process.myPid()
        if (!(p.startsWith("/proc/self/") || p.startsWith("/proc/" + pid + "/"))) return false
        return p.endsWith("/maps") || p.endsWith("/smaps") ||
                p.endsWith("/mounts") || p.endsWith("/mountinfo") ||
                p.endsWith("/status")
    }

    private fun build(ctx: Context, path: String, now: Long): String? {
        val raw: String
        internalRead = true
        try {
            raw = File(path).readText()
        } catch (t: Throwable) {
            return null
        } finally {
            internalRead = false
        }

        val cleaned = if (path.endsWith("/status")) {
            raw.replace(Regex("(?m)^TracerPid:.*$"), "TracerPid:\t0")
        } else {
            raw.lineSequence().filter { !isBadLine(it) }.joinToString("\n")
        }

        return try {
            val dir = File(ctx.cacheDir, "ei")
            dir.mkdirs()
            val out = File(dir, path.trim('/').replace('/', '_'))
            out.writeText(cleaned)
            cache[path] = Entry(now, out.absolutePath)
            out.absolutePath
        } catch (t: Throwable) {
            null
        }
    }

    private fun isBadLine(line: String): Boolean {
        if (line.isEmpty()) return false
        val s = line.lowercase()
        for (b in BAD) if (s.contains(b)) return true
        val trimmed = s.trimEnd()
        return trimmed.endsWith("/su") || s.contains("/su ")
    }
}
