package io.github.immaghzbad.aetherst.shared.net

actual object WarpScoutPlatform {
    /** Android cannot execute a bundled Go binary from app storage, so the in-app probe is used. */
    actual fun engineBinaryPath(): String? = null

    actual fun workDir(): String = ""
}
