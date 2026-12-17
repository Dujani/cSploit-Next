package org.csploit.android.ui.compose

import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import androidx.fragment.app.FragmentContainerView

/**
 * Único AndroidView de estas pantallas: el contenedor que aloja el
 * fragmento (cuya vista ya es Compose puro con setContent). No hay
 * dependencia fragment-compose en el proyecto y no se toca
 * build.gradle, así que el FragmentManager necesita este
 * FragmentContainerView en la jerarquía, creado y colgado de forma
 * síncrona en onCreate de la actividad (antes de que Compose
 * componga) para que la restauración tras muerte del proceso
 * encuentre su id; al componer, AndroidView adopta ese contenedor.
 */
@Composable
fun FragmentHost(container: FragmentContainerView) {
    AndroidView(
        factory = {
            (container.parent as? ViewGroup)?.removeView(container)
            container
        },
        modifier = Modifier.fillMaxSize()
    )
}

/** Raíz + contenedor de fragmento listos para setContentView. */
fun fragmentHostRoot(
    activity: android.app.Activity,
    containerId: Int
): Pair<FrameLayout, FragmentContainerView> {
    val container = FragmentContainerView(activity).apply {
        id = containerId
        layoutParams = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        )
    }
    val root = FrameLayout(activity).apply {
        layoutParams = ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        )
        addView(container)
    }
    return root to container
}
