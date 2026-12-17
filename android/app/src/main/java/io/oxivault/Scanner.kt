// Scans the pairing code with CameraX: 1080p for both the preview and the
// frames it reads, continuous focus, and a refocus on the middle (or where
// it's tapped) every few seconds until the code is read.
package io.oxivault

import android.util.Size
import android.view.ViewGroup
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.oxivault.core.QrRead
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

@Composable
fun Scanner(found: (String) -> Unit, close: () -> Unit) {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val view = remember {
        PreviewView(ctx).apply {
            // A texture, so that it shows inside a dialog's window too.
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
            layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        }
    }
    var error by remember { mutableStateOf<String?>(null) }
    var camera by remember { mutableStateOf<Camera?>(null) }
    val done = remember { AtomicBoolean(false) }
    fun focus(x: Float = view.width / 2f, y: Float = view.height / 2f) {
        val c = camera ?: return
        if (view.width == 0) return
        val p = view.meteringPointFactory.createPoint(x, y)
        runCatching { c.cameraControl.startFocusAndMetering(FocusMeteringAction.Builder(p, FocusMeteringAction.FLAG_AF or FocusMeteringAction.FLAG_AE).setAutoCancelDuration(3, TimeUnit.SECONDS).build()) }
    }
    DisposableEffect(Unit) {
        val work = Executors.newSingleThreadExecutor()
        val future = ProcessCameraProvider.getInstance(ctx)
        future.addListener({
            try {
                val provider = future.get()
                val res = ResolutionSelector.Builder().setResolutionStrategy(ResolutionStrategy(Size(1920, 1080), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER)).build()
                val preview = Preview.Builder().setResolutionSelector(res).build().also { it.surfaceProvider = view.surfaceProvider }
                val analysis = ImageAnalysis.Builder().setResolutionSelector(res).setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                var buf = ByteArray(0)
                analysis.setAnalyzer(work) { img ->
                    try {
                        if (done.get()) return@setAnalyzer
                        val plane = img.planes[0]
                        val b = plane.buffer.apply { rewind() }
                        val stride = plane.rowStride
                        if (buf.size != stride * img.height) buf = ByteArray(stride * img.height)
                        b.get(buf, 0, minOf(b.remaining(), buf.size))
                        val text = QrRead.decode(buf, stride, img.width, img.height)
                        if (text != null && done.compareAndSet(false, true)) view.post { found(text) }
                    } catch (_: Exception) {
                    } finally {
                        img.close()
                    }
                }
                provider.unbindAll()
                camera = provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (e: Exception) {
                error = "The camera can't be used: ${e.message}"
            }
        }, ctx.mainExecutor)
        onDispose {
            done.set(true)
            runCatching { future.get().unbindAll() }
            work.shutdown()
        }
    }
    // Continuous focus can settle on the room behind a monitor: nudge it.
    LaunchedEffect(camera) {
        while (camera != null && !done.get()) {
            kotlinx.coroutines.delay(500)
            focus()
            kotlinx.coroutines.delay(2500)
        }
    }
    Dialog(onDismissRequest = close, properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false)) {
        Box(Modifier.fillMaxSize().background(Color.Black)) {
            AndroidView({ view }, Modifier.fillMaxSize())
            Canvas(Modifier.fillMaxSize()) {
                val s = minOf(size.width, size.height) * 0.7f
                val at = Offset((size.width - s) / 2, (size.height - s) / 2)
                drawRoundRect(Color.White, at, androidx.compose.ui.geometry.Size(s, s), CornerRadius(24f), style = Stroke(4.dp.toPx()))
            }
            Box(
                Modifier.fillMaxSize().pointerTap { x, y -> focus(x, y) },
            )
            Column(Modifier.align(Alignment.BottomCenter).fillMaxWidth().background(Color(0xB0000000)).padding(20.dp).navigationBarsPadding(), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(error ?: "Hold the phone 20–40 cm from the code on the PC. Tap to focus.", color = Color.White)
                Spacer(Modifier.height(12.dp))
                OutlinedButton(onClick = close) { Text("Cancel", color = Color.White) }
            }
        }
    }
}

private fun Modifier.pointerTap(tap: (Float, Float) -> Unit) = this.then(
    Modifier.pointerInput(Unit) { detectTapGestures { tap(it.x, it.y) } },
)
