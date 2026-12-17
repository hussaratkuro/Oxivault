// Reads the pairing code from a camera frame's brightness plane.
package io.oxivault.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

object QrRead {
    private val hints = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    /**
     * `y` holds `height` rows of `stride` bytes. The middle of the picture is
     * read first (where the frame on screen is), then all of it; each both
     * with local thresholds and with one for the whole, which copes better
     * with a monitor's moiré.
     */
    fun decode(y: ByteArray, stride: Int, width: Int, height: Int): String? {
        val side = (minOf(width, height) * 0.8).toInt()
        val areas = listOf(intArrayOf((width - side) / 2, (height - side) / 2, side, side), intArrayOf(0, 0, width, height))
        val reader = QRCodeReader()
        for ((l, t, w, h) in areas) {
            val src = PlanarYUVLuminanceSource(y, stride, height, l, t, w, h, false)
            for (bitmap in listOf(BinaryBitmap(HybridBinarizer(src)), BinaryBitmap(GlobalHistogramBinarizer(src)))) {
                try {
                    return reader.decode(bitmap, hints).text
                } catch (_: ReaderException) {
                    reader.reset()
                }
            }
        }
        return null
    }
}
