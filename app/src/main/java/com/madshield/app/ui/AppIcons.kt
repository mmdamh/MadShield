package com.madshield.app.ui

import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.madshield.app.ui.theme.Mad
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** An app as a list row shows it. */
internal class AppFace(val packageName: String, val label: String, val icon: ImageBitmap?)

/**
 * Names and icons of installed apps, loaded once and kept in memory while the app lives. [load] and [ofUid] read the
 * package manager and draw the icon, so call them off the main thread.
 */
internal object AppFaces {
    /** Icons are drawn once at this size (about 40 dp on a dense screen), so a long list stays small in memory. */
    private const val PX = 112
    private const val KEEP = 250

    private val cache = object : LinkedHashMap<String, AppFace>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, AppFace>?): Boolean = size > KEEP
    }

    fun cached(packageName: String): AppFace? = synchronized(cache) { cache[packageName] }

    fun load(pm: PackageManager, packageName: String): AppFace? {
        cached(packageName)?.let { return it }
        val face = runCatching {
            val info = pm.getApplicationInfo(packageName, 0)
            AppFace(packageName, pm.getApplicationLabel(info).toString(), runCatching { draw(pm.getApplicationIcon(info)) }.getOrNull())
        }.getOrNull() ?: return null
        synchronized(cache) { cache[packageName] = face }
        return face
    }

    /** The app behind a uid; where several packages share one (system services), "android" or the first by name. */
    fun ofUid(pm: PackageManager, uid: Int): AppFace? {
        if (uid < 0) return null
        val names = runCatching { pm.getPackagesForUid(uid) }.getOrNull()?.sorted() ?: return null
        val pkg = names.firstOrNull { it == "android" } ?: names.firstOrNull() ?: return null
        return load(pm, pkg)
    }

    private fun draw(d: Drawable): ImageBitmap {
        val bitmap = Bitmap.createBitmap(PX, PX, Bitmap.Config.ARGB_8888)
        d.setBounds(0, 0, PX, PX)
        d.draw(Canvas(bitmap))
        return bitmap.asImageBitmap()
    }
}

/** The icon of [face], or a quiet blank square of the same size while it is loading or unknown. */
@Composable
internal fun AppIcon(face: AppFace?, size: Dp = 36.dp) {
    val icon = face?.icon
    if (icon != null) Image(icon, contentDescription = null, modifier = Modifier.size(size))
    else Box(Modifier.size(size).clip(RoundedCornerShape(10.dp)).background(Mad.colors.inkFaint.copy(alpha = 0.25f)))
}

/** Loads an app's face when its row is first shown (a lazy list only asks for the rows on screen). */
@Composable
internal fun rememberAppFace(pm: PackageManager, packageName: String): AppFace? {
    val face by produceState(AppFaces.cached(packageName), packageName) {
        value = AppFaces.cached(packageName) ?: withContext(Dispatchers.IO) { AppFaces.load(pm, packageName) }
    }
    return face
}
