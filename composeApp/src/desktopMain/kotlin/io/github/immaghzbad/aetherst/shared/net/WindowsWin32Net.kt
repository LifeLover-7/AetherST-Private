package io.github.immaghzbad.aetherst.shared.net

import com.sun.jna.CallbackReference
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import com.sun.jna.ptr.PointerByReference
import com.sun.jna.win32.StdCallLibrary
import io.github.immaghzbad.aetherst.shared.data.LogRepository
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

internal data class WinSocketInfo(
    val pid: Long,
    val protocol: String,
    val localEndpoint: String,
    val remoteEndpoint: String,
    val isLoopback: Boolean,
    val isEstablishedOrActive: Boolean
)

internal data class WinProcessMeta(
    val pid: Long,
    val imagePath: String?,
    val imageName: String,
    val startEpochMs: Long?,
    val ioReadBytes: Long,
    val ioWriteBytes: Long
)

internal data class WinServiceInfo(
    val serviceName: String,
    val displayName: String,
    val pid: Long
)

internal data class TcpTerminateResult(
    val attempted: Int,
    val closed: Int,
    val ipv6Skipped: Int,
    val lastError: Int? = null
)

internal data class WinInterfaceCounters(
    val nonLoopbackPhysicalRxBytes: Long,
    val nonLoopbackPhysicalTxBytes: Long,
    val tunRxBytes: Long,
    val tunTxBytes: Long,
    val hasActivePhysical: Boolean,
    val hasActiveTun: Boolean
)

internal interface Kernel32Net : StdCallLibrary {
    fun OpenProcess(dwDesiredAccess: Int, bInheritHandle: Boolean, dwProcessId: Int): Pointer?
    fun CloseHandle(hObject: Pointer): Boolean
    fun GetCurrentProcess(): Pointer
    fun QueryFullProcessImageNameW(hProcess: Pointer, dwFlags: Int, lpExeName: CharArray, lpdwSize: IntByReference): Boolean
    fun GetProcessTimes(
        hProcess: Pointer,
        lpCreationTime: Memory,
        lpExitTime: Memory,
        lpKernelTime: Memory,
        lpUserTime: Memory
    ): Boolean
    fun GetProcessIoCounters(hProcess: Pointer, lpIoCounters: Memory): Boolean

    companion object {
        val INSTANCE: Kernel32Net? by lazy {
            runCatching { Native.load("kernel32", Kernel32Net::class.java) }.getOrNull()
        }
    }
}

internal interface PsapiNet : StdCallLibrary {
    fun EnumProcesses(pProcessIds: IntArray, cb: Int, pBytesReturned: IntByReference): Boolean

    companion object {
        val INSTANCE: PsapiNet? by lazy {
            runCatching { Native.load("psapi", PsapiNet::class.java) }.getOrNull()
        }
    }
}

internal interface IpHlpApiNet : StdCallLibrary {
    fun GetExtendedTcpTable(
        pTcpTable: Pointer?,
        pdwSize: IntByReference,
        bOrder: Boolean,
        ulAf: Int,
        TableClass: Int,
        Reserved: Int
    ): Int

    fun GetExtendedUdpTable(
        pUdpTable: Pointer?,
        pdwSize: IntByReference,
        bOrder: Boolean,
        ulAf: Int,
        TableClass: Int,
        Reserved: Int
    ): Int

    fun GetIfTable2(Table: PointerByReference): Int
    fun FreeMibTable(Memory: Pointer)
    fun SetTcpEntry(pTcpRow: Pointer): Int
    fun GetBestRoute(dwDestAddr: Int, dwSourceAddr: Int, pBestRoute: Pointer): Int
    fun CreateIpForwardEntry(pRoute: Pointer): Int
    fun DeleteIpForwardEntry(pRoute: Pointer): Int
    fun ConvertInterfaceIndexToLuid(InterfaceIndex: Int, InterfaceLuid: Pointer): Int
    fun ConvertInterfaceLuidToAlias(InterfaceLuid: Pointer, InterfaceAlias: CharArray, Length: Int): Int
    fun GetPerAdapterInfo(IfIndex: Int, pPerAdapterInfo: Pointer?, pOutBufLen: IntByReference): Int

    companion object {
        val INSTANCE: IpHlpApiNet? by lazy {
            runCatching { Native.load("iphlpapi", IpHlpApiNet::class.java) }.getOrNull()
        }
    }
}

internal interface Advapi32Net : StdCallLibrary {
    fun OpenProcessToken(ProcessHandle: Pointer, DesiredAccess: Int, TokenHandle: PointerByReference): Boolean
    fun GetTokenInformation(
        TokenHandle: Pointer,
        TokenInformationClass: Int,
        TokenInformation: Memory,
        TokenInformationLength: Int,
        ReturnLength: IntByReference
    ): Boolean

    fun OpenSCManagerW(lpMachineName: Pointer?, lpDatabaseName: Pointer?, dwDesiredAccess: Int): Pointer?
    fun EnumServicesStatusExW(
        hSCManager: Pointer,
        InfoLevel: Int,
        dwServiceType: Int,
        dwServiceState: Int,
        lpServices: Pointer?,
        cbBufSize: Int,
        pcbBytesNeeded: IntByReference,
        lpServicesReturned: IntByReference,
        lpResumeHandle: IntByReference?,
        pszGroupName: Pointer?
    ): Boolean
    fun CloseServiceHandle(hSCObject: Pointer): Boolean

    fun StartTraceW(TraceHandle: LongByReference, InstanceName: WString, Properties: Pointer): Int
    fun ControlTraceW(TraceHandle: Long, InstanceName: WString?, Properties: Pointer, ControlCode: Int): Int
    fun EnableTraceEx2(
        TraceHandle: Long,
        ProviderId: Pointer,
        ControlCode: Int,
        Level: Byte,
        MatchAnyKeyword: Long,
        MatchAllKeyword: Long,
        Timeout: Int,
        EnableParameters: Pointer?
    ): Int
    fun OpenTraceW(Logfile: Pointer): Long
    fun ProcessTrace(HandleArray: LongArray, HandleCount: Int, StartTime: Pointer?, EndTime: Pointer?): Int
    fun CloseTrace(TraceHandle: Long): Int

    companion object {
        val INSTANCE: Advapi32Net? by lazy {
            runCatching { Native.load("advapi32", Advapi32Net::class.java) }.getOrNull()
        }
    }
}

internal object WindowsWin32Net {
    private const val PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    private const val TOKEN_QUERY = 0x0008
    private const val TOKEN_ELEVATION_CLASS = 20
    private const val ERROR_INSUFFICIENT_BUFFER = 122
    private const val AF_INET = 2
    private const val AF_INET6 = 23
    private const val TCP_TABLE_OWNER_PID_ALL = 5
    private const val UDP_TABLE_OWNER_PID = 1
    private const val SC_MANAGER_ENUMERATE_SERVICE = 0x0004
    private const val SC_ENUM_PROCESS_INFO = 0
    private const val SERVICE_WIN32 = 0x00000030
    private const val SERVICE_ACTIVE = 0x00000001
    private const val IF_TYPE_SOFTWARE_LOOPBACK = 24
    private const val IF_OPER_STATUS_UP = 1
    private const val FILETIME_EPOCH_DIFF_MS = 11_644_473_600_000L

    fun isProcessElevated(): Boolean {
        val adv = Advapi32Net.INSTANCE ?: return false
        val k32 = Kernel32Net.INSTANCE ?: return false
        val tokenRef = PointerByReference()
        if (!adv.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_QUERY, tokenRef)) return false
        val token = tokenRef.value ?: return false
        return try {
            val info = Memory(4L)
            val retLen = IntByReference()
            if (!adv.GetTokenInformation(token, TOKEN_ELEVATION_CLASS, info, 4, retLen)) {
                false
            } else {
                info.getInt(0) != 0
            }
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { k32.CloseHandle(token) }
        }
    }

    fun enumerateRunningPids(): Set<Long> {
        val psapi = PsapiNet.INSTANCE ?: return emptySet()
        var cap = 2048
        repeat(3) {
            val arr = IntArray(cap)
            val needed = IntByReference()
            if (psapi.EnumProcesses(arr, cap * 4, needed)) {
                val count = (needed.value / 4).coerceIn(0, arr.size)
                if (count < cap) {
                    val out = HashSet<Long>(count + 8)
                    for (i in 0 until count) {
                        out.add(arr[i].toLong() and 0xFFFFFFFFL)
                    }
                    return out
                }
            }
            cap *= 2
        }
        return emptySet()
    }

    fun queryProcessMetadata(pid: Long): WinProcessMeta? {
        if (pid <= 0L) {
            return WinProcessMeta(0L, null, "System Idle Process", null, 0L, 0L)
        }
        if (pid == 4L) {
            return WinProcessMeta(4L, null, "System (Kernel)", null, 0L, 0L)
        }
        val k32 = Kernel32Net.INSTANCE ?: return null
        val handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid.toInt())
        if (handle == null || Pointer.nativeValue(handle) == 0L || Pointer.nativeValue(handle) == -1L) {
            // Fallback via Java ProcessHandle when Win32 restricted handle blocks query
            val cmd = runCatching { ProcessHandle.of(pid).orElse(null)?.info()?.command()?.orElse(null) }.getOrNull()
            val leaf = cmd?.replace('\\', '/')?.substringAfterLast('/') ?: "PID $pid"
            return WinProcessMeta(pid, cmd, leaf, null, 0L, 0L)
        }
        return try {
            val pathChars = CharArray(1024)
            val lenRef = IntByReference(pathChars.size)
            val imagePath = if (k32.QueryFullProcessImageNameW(handle, 0, pathChars, lenRef) && lenRef.value > 0) {
                String(pathChars, 0, lenRef.value.coerceAtMost(pathChars.size))
            } else {
                null
            }
            val cTime = Memory(8L)
            val eTime = Memory(8L)
            val ktTime = Memory(8L)
            val uTime = Memory(8L)
            val startEpochMs = if (k32.GetProcessTimes(handle, cTime, eTime, ktTime, uTime)) {
                val lo = cTime.getInt(0).toLong() and 0xFFFFFFFFL
                val hi = cTime.getInt(4).toLong() and 0xFFFFFFFFL
                val raw100Ns = (hi shl 32) or lo
                if (raw100Ns > 0L) (raw100Ns / 10_000L) - FILETIME_EPOCH_DIFF_MS else null
            } else {
                null
            }
            val ioBuf = Memory(48L)
            var rx = 0L
            var tx = 0L
            if (k32.GetProcessIoCounters(handle, ioBuf)) {
                rx = ioBuf.getLong(24L).coerceAtLeast(0L)
                tx = ioBuf.getLong(32L).coerceAtLeast(0L)
            }
            val imageName = imagePath?.replace('\\', '/')?.substringAfterLast('/')?.ifBlank { null }
                ?: runCatching { ProcessHandle.of(pid).orElse(null)?.info()?.command()?.orElse(null)?.replace('\\', '/')?.substringAfterLast('/') }.getOrNull()
                ?: "PID $pid"
            WinProcessMeta(pid, imagePath, imageName, startEpochMs, rx, tx)
        } finally {
            runCatching { k32.CloseHandle(handle) }
        }
    }

    fun queryActiveServicesByPid(): Map<Long, List<WinServiceInfo>> {
        val adv = Advapi32Net.INSTANCE ?: return emptyMap()
        val scm = adv.OpenSCManagerW(null, null, SC_MANAGER_ENUMERATE_SERVICE) ?: return emptyMap()
        return try {
            val needed = IntByReference(0)
            val count = IntByReference(0)
            adv.EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, null, 0, needed, count, null, null)
            val bytes = needed.value
            if (bytes <= 0) return emptyMap()
            val mem = Memory(bytes.toLong())
            val ok = adv.EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, mem, bytes, needed, count, null, null)
            if (!ok || count.value <= 0) return emptyMap()
            val result = HashMap<Long, MutableList<WinServiceInfo>>()
            // Verified 64-bit ENUM_SERVICE_STATUS_PROCESSW layout: size=56, dwProcessId offset=44
            val stride = 56L
            for (i in 0 until count.value) {
                val base = i * stride
                val svcNamePtr = mem.getPointer(base)
                val dispNamePtr = mem.getPointer(base + 8L)
                val pid = mem.getInt(base + 44L).toLong() and 0xFFFFFFFFL
                if (pid <= 0L) continue
                val svcName = svcNamePtr?.getWideString(0) ?: continue
                val dispName = dispNamePtr?.getWideString(0) ?: svcName
                result.getOrPut(pid) { mutableListOf() }.add(WinServiceInfo(svcName, dispName, pid))
            }
            result
        } catch (_: Throwable) {
            emptyMap()
        } finally {
            runCatching { adv.CloseServiceHandle(scm) }
        }
    }

    fun queryActiveSockets(): List<WinSocketInfo> {
        val iph = IpHlpApiNet.INSTANCE ?: return emptyList()
        val sockets = ArrayList<WinSocketInfo>(128)
        readTcpTable(iph, AF_INET, isIpv6 = false, out = sockets)
        readTcpTable(iph, AF_INET6, isIpv6 = true, out = sockets)
        readUdpTable(iph, AF_INET, isIpv6 = false, out = sockets)
        readUdpTable(iph, AF_INET6, isIpv6 = true, out = sockets)
        return sockets
    }

    /**
     * In-process lookup of the PID owning an IPv4 TCP listening socket on [port],
     * avoiding expensive `netstat.exe` subprocess spawning during router startup.
     */
    fun findTcpListeningPid(port: Int, loopbackOnly: Boolean = true): Long? {
        if (port !in 1..65535) return null
        val iph = IpHlpApiNet.INSTANCE ?: return null
        val sizeRef = IntByReference(0)
        val first = iph.GetExtendedTcpTable(null, sizeRef, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if (first != ERROR_INSUFFICIENT_BUFFER && first != 0) return null
        val bufSize = sizeRef.value.coerceAtLeast(4096)
        val mem = Memory(bufSize.toLong())
        if (iph.GetExtendedTcpTable(mem, sizeRef, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return null
        val count = mem.getInt(0L).coerceAtLeast(0)
        for (i in 0 until count) {
            val base = 4L + i * 24L
            if (base + 24L > bufSize) break
            val state = mem.getInt(base)
            if (state != 2 /* MIB_TCP_STATE_LISTEN */) continue
            val localPort = ntohs(mem.getInt(base + 8L))
            if (localPort != port) continue
            val localRaw = mem.getInt(base + 4L)
            if (!loopbackOnly || localRaw == 0x0100007F || localRaw == 0) {
                return mem.getInt(base + 20L).toLong() and 0xFFFFFFFFL
            }
        }
        return null
    }

    /**
     * Terminates active non-loopback IPv4 TCP connections owned by [pid] using Win32
     * `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` without killing the process itself.
     * Note: Windows `SetTcpEntry` only supports IPv4 TCB deletion; active IPv6 sockets
     * are counted in [TcpTerminateResult.ipv6Skipped] for transparent reporting.
     */
    fun closeProcessTcpConnections(pid: Long): TcpTerminateResult {
        val iph = IpHlpApiNet.INSTANCE ?: return TcpTerminateResult(0, 0, 0, lastError = -1)
        val sizeRef = IntByReference(0)
        val first = iph.GetExtendedTcpTable(null, sizeRef, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        var attempted = 0
        var closed = 0
        var lastErr: Int? = null
        if (first == ERROR_INSUFFICIENT_BUFFER || first == 0) {
            val bufSize = sizeRef.value.coerceAtLeast(4096)
            val mem = Memory(bufSize.toLong())
            if (iph.GetExtendedTcpTable(mem, sizeRef, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == 0) {
                val count = mem.getInt(0L).coerceAtLeast(0)
                val rowMem = Memory(20L)
                for (i in 0 until count) {
                    val base = 4L + i * 24L
                    if (base + 24L > bufSize) break
                    val rowPid = mem.getInt(base + 20L).toLong() and 0xFFFFFFFFL
                    if (rowPid != pid) continue
                    val state = mem.getInt(base)
                    if (state == 1 /* CLOSED */ || state == 2 /* LISTEN */ || state == 12 /* DELETE_TCB */) continue
                    val localRaw = mem.getInt(base + 4L)
                    val remoteRaw = mem.getInt(base + 12L)
                    val remotePort = ntohs(mem.getInt(base + 16L))
                    if (remoteRaw == 0 || remotePort == 0) continue
                    if (localRaw == 0x0100007F && remoteRaw == 0x0100007F) continue

                    attempted++
                    rowMem.setInt(0L, 12) // MIB_TCP_STATE_DELETE_TCB
                    rowMem.setInt(4L, localRaw)
                    rowMem.setInt(8L, mem.getInt(base + 8L))
                    rowMem.setInt(12L, remoteRaw)
                    rowMem.setInt(16L, mem.getInt(base + 16L))
                    val rc = iph.SetTcpEntry(rowMem)
                    if (rc == 0) {
                        closed++
                    } else {
                        lastErr = rc
                    }
                }
            }
        }
        val ipv6Active = ArrayList<WinSocketInfo>(16).also {
            readTcpTable(iph, AF_INET6, isIpv6 = true, out = it)
        }.count { it.pid == pid && !it.isLoopback && it.isEstablishedOrActive }
        return TcpTerminateResult(attempted = attempted, closed = closed, ipv6Skipped = ipv6Active, lastError = lastErr)
    }

    fun queryInterfaceOctets(): WinInterfaceCounters? {
        val iph = IpHlpApiNet.INSTANCE ?: return null
        val tableRef = PointerByReference()
        val rc = iph.GetIfTable2(tableRef)
        if (rc != 0) return null
        val tablePtr = tableRef.value ?: return null
        return try {
            val numEntries = tablePtr.getInt(0L)
            if (numEntries <= 0 || numEntries > 4096) return null
            // Verified 64-bit MIB_IF_TABLE2: NumEntries(4B)+pad(4B) -> Table starts at +8, MIB_IF_ROW2 stride=1352
            val rowStart = 8L
            val stride = 1352L
            var physRx = 0L
            var physTx = 0L
            var tunRx = 0L
            var tunTx = 0L
            var hasPhys = false
            var hasTun = false
            for (i in 0 until numEntries) {
                val base = rowStart + i * stride
                val type = tablePtr.getInt(base + 1128L)
                val operStatus = tablePtr.getInt(base + 1156L)
                if (operStatus != IF_OPER_STATUS_UP || type == IF_TYPE_SOFTWARE_LOOPBACK) continue
                val alias = tablePtr.getWideString(base + 28L)
                val inOctets = tablePtr.getLong(base + 1208L).coerceAtLeast(0L)
                val outOctets = tablePtr.getLong(base + 1280L).coerceAtLeast(0L)
                if (alias.contains("AetherTun", ignoreCase = true) || alias.contains("Wintun", ignoreCase = true)) {
                    tunRx += inOctets
                    tunTx += outOctets
                    hasTun = true
                } else {
                    // Exclude Windows virtual switch / pseudo filter duplicates where alias begins with vEthernet only if primary exists; keep physical & Wi-Fi/Ethernet NICs
                    if (!alias.contains("Loopback", ignoreCase = true) && !alias.contains("Teredo", ignoreCase = true)) {
                        physRx += inOctets
                        physTx += outOctets
                        hasPhys = true
                    }
                }
            }
            WinInterfaceCounters(physRx, physTx, tunRx, tunTx, hasPhys, hasTun)
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { iph.FreeMibTable(tablePtr) }
        }
    }

    private fun readTcpTable(iph: IpHlpApiNet, af: Int, isIpv6: Boolean, out: MutableList<WinSocketInfo>) {
        val sizeRef = IntByReference(0)
        val first = iph.GetExtendedTcpTable(null, sizeRef, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        if (first != ERROR_INSUFFICIENT_BUFFER && first != 0) return
        val bufSize = sizeRef.value.coerceAtLeast(4096)
        val mem = Memory(bufSize.toLong())
        if (iph.GetExtendedTcpTable(mem, sizeRef, false, af, TCP_TABLE_OWNER_PID_ALL, 0) != 0) return
        val count = mem.getInt(0L).coerceAtLeast(0)
        if (!isIpv6) {
            // MIB_TCPROW_OWNER_PID: 24 bytes per row
            for (i in 0 until count) {
                val base = 4L + i * 24L
                if (base + 24L > bufSize) break
                val state = mem.getInt(base)
                val localRaw = mem.getInt(base + 4L)
                val localPort = ntohs(mem.getInt(base + 8L))
                val remoteRaw = mem.getInt(base + 12L)
                val remotePort = ntohs(mem.getInt(base + 16L))
                val pid = mem.getInt(base + 20L).toLong() and 0xFFFFFFFFL
                val localIp = ipv4IntToString(localRaw)
                val remoteIp = ipv4IntToString(remoteRaw)
                val isLoop = (localIp == "127.0.0.1" && remoteIp == "127.0.0.1") ||
                    (remoteIp == "127.0.0.1" && remotePort > 0)
                val isActive = state == 5 /* ESTABLISHED */ || state == 3 /* SYN_SENT */ || state == 4 /* SYN_RCVD */
                out.add(
                    WinSocketInfo(
                        pid = pid,
                        protocol = "TCP",
                        localEndpoint = "$localIp:$localPort",
                        remoteEndpoint = if (remotePort > 0 && remoteRaw != 0) "$remoteIp:$remotePort" else "",
                        isLoopback = isLoop,
                        isEstablishedOrActive = isActive
                    )
                )
            }
        } else {
            // MIB_TCP6ROW_OWNER_PID: 56 bytes per row
            for (i in 0 until count) {
                val base = 4L + i * 56L
                if (base + 56L > bufSize) break
                val localBytes = mem.getByteArray(base, 16)
                val localPort = ntohs(mem.getInt(base + 20L))
                val remoteBytes = mem.getByteArray(base + 24L, 16)
                val remotePort = ntohs(mem.getInt(base + 44L))
                val state = mem.getInt(base + 48L)
                val pid = mem.getInt(base + 52L).toLong() and 0xFFFFFFFFL
                val localIp = ipv6BytesToString(localBytes)
                val remoteIp = ipv6BytesToString(remoteBytes)
                val isLoop = localIp == "::1" || remoteIp == "::1"
                val isActive = state == 5 || state == 3 || state == 4
                out.add(
                    WinSocketInfo(
                        pid = pid,
                        protocol = "TCP6",
                        localEndpoint = "[$localIp]:$localPort",
                        remoteEndpoint = if (remotePort > 0 && remoteBytes.any { it != 0.toByte() }) "[$remoteIp]:$remotePort" else "",
                        isLoopback = isLoop,
                        isEstablishedOrActive = isActive
                    )
                )
            }
        }
    }

    private fun readUdpTable(iph: IpHlpApiNet, af: Int, isIpv6: Boolean, out: MutableList<WinSocketInfo>) {
        val sizeRef = IntByReference(0)
        val first = iph.GetExtendedUdpTable(null, sizeRef, false, af, UDP_TABLE_OWNER_PID, 0)
        if (first != ERROR_INSUFFICIENT_BUFFER && first != 0) return
        val bufSize = sizeRef.value.coerceAtLeast(4096)
        val mem = Memory(bufSize.toLong())
        if (iph.GetExtendedUdpTable(mem, sizeRef, false, af, UDP_TABLE_OWNER_PID, 0) != 0) return
        val count = mem.getInt(0L).coerceAtLeast(0)
        if (!isIpv6) {
            for (i in 0 until count) {
                val base = 4L + i * 12L
                if (base + 12L > bufSize) break
                val localIp = ipv4IntToString(mem.getInt(base))
                val localPort = ntohs(mem.getInt(base + 4L))
                val pid = mem.getInt(base + 8L).toLong() and 0xFFFFFFFFL
                out.add(
                    WinSocketInfo(
                        pid = pid,
                        protocol = "UDP",
                        localEndpoint = "$localIp:$localPort",
                        remoteEndpoint = "",
                        isLoopback = localIp == "127.0.0.1",
                        isEstablishedOrActive = localPort > 0
                    )
                )
            }
        } else {
            for (i in 0 until count) {
                val base = 4L + i * 28L
                if (base + 28L > bufSize) break
                val localBytes = mem.getByteArray(base, 16)
                val localIp = ipv6BytesToString(localBytes)
                val localPort = ntohs(mem.getInt(base + 20L))
                val pid = mem.getInt(base + 24L).toLong() and 0xFFFFFFFFL
                out.add(
                    WinSocketInfo(
                        pid = pid,
                        protocol = "UDP6",
                        localEndpoint = "[$localIp]:$localPort",
                        remoteEndpoint = "",
                        isLoopback = localIp == "::1",
                        isEstablishedOrActive = localPort > 0
                    )
                )
            }
        }
    }

    private fun ntohs(raw: Int): Int {
        val low = raw and 0xFFFF
        return ((low and 0xFF) shl 8) or ((low ushr 8) and 0xFF)
    }

    private fun ipv4IntToString(addr: Int): String =
        "${addr and 0xFF}.${(addr ushr 8) and 0xFF}.${(addr ushr 16) and 0xFF}.${(addr ushr 24) and 0xFF}"

    private fun ipv6BytesToString(bytes: ByteArray): String =
        runCatching { InetAddress.getByAddress(bytes).hostAddress ?: "::" }.getOrDefault("::")

    internal fun uuidToWin32GuidMemory(uuidStr: String): Memory {
        val uuid = UUID.fromString(uuidStr)
        val mem = Memory(16L)
        val bb = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN)
        bb.putLong(uuid.mostSignificantBits)
        bb.putLong(uuid.leastSignificantBits)
        val raw = bb.array()
        val winBytes = ByteArray(16)
        // Data1 (4B LE), Data2 (2B LE), Data3 (2B LE), Data4 (8B BE)
        winBytes[0] = raw[3]; winBytes[1] = raw[2]; winBytes[2] = raw[1]; winBytes[3] = raw[0]
        winBytes[4] = raw[5]; winBytes[5] = raw[4]
        winBytes[6] = raw[7]; winBytes[7] = raw[6]
        System.arraycopy(raw, 8, winBytes, 8, 8)
        mem.write(0L, winBytes, 0, 16)
        return mem
    }

    data class NativeDefaultRouteInfo(
        val interfaceIndex: Int,
        val interfaceAlias: String,
        val gatewayIp: String,
        val primaryDns: String
    )

    private fun ipv4StringToNativeInt(ip: String): Int? {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0 until 4) {
            val v = parts[i].toIntOrNull() ?: return null
            if (v !in 0..255) return null
            bytes[i] = v.toByte()
        }
        return (bytes[0].toInt() and 0xFF) or
            ((bytes[1].toInt() and 0xFF) shl 8) or
            ((bytes[2].toInt() and 0xFF) shl 16) or
            ((bytes[3].toInt() and 0xFF) shl 24)
    }

    private fun prefixLengthToNativeMask(prefix: Int): Int {
        if (prefix <= 0) return 0
        val hostMask = if (prefix >= 32) -1 else (-1 shl (32 - prefix))
        return ((hostMask ushr 24) and 0xFF) or
            (((hostMask ushr 16) and 0xFF) shl 8) or
            (((hostMask ushr 8) and 0xFF) shl 16) or
            ((hostMask and 0xFF) shl 24)
    }

    private fun parseIpv4RouteEntry(entry: String): Pair<Int, Int>? {
        val trimmed = entry.trim()
        if (trimmed.isEmpty()) return null
        return if (trimmed.contains('/')) {
            val ip = ipv4StringToNativeInt(trimmed.substringBefore('/')) ?: return null
            val prefix = trimmed.substringAfter('/').toIntOrNull()?.takeIf { it in 0..32 } ?: return null
            (ip and prefixLengthToNativeMask(prefix)) to prefixLengthToNativeMask(prefix)
        } else {
            val ip = ipv4StringToNativeInt(trimmed) ?: return null
            ip to -1
        }
    }

    fun detectPhysicalDefaultRoute(): NativeDefaultRouteInfo? {
        val iph = IpHlpApiNet.INSTANCE ?: return null
        val probeDest = ipv4StringToNativeInt("1.1.1.1") ?: return null
        val row = Memory(56L).also { it.clear() }
        if (iph.GetBestRoute(probeDest, 0, row) != 0) return null
        val ifIndex = row.getInt(16L)
        val gwIp = ipv4IntToString(row.getInt(12L))
        if (ifIndex <= 0 || gwIp == "0.0.0.0" || gwIp.startsWith("198.18.")) return null

        val luid = Memory(8L).also { it.clear() }
        if (iph.ConvertInterfaceIndexToLuid(ifIndex, luid) != 0) return null
        val aliasChars = CharArray(257)
        if (iph.ConvertInterfaceLuidToAlias(luid, aliasChars, aliasChars.size) != 0) return null
        val nulIdx = aliasChars.indexOf('\u0000')
        val alias = (if (nulIdx >= 0) String(aliasChars, 0, nulIdx) else String(aliasChars)).trim()
        if (alias.isBlank() || alias.equals("AetherST", ignoreCase = true) ||
            alias.contains("Loopback", ignoreCase = true) ||
            alias.contains("vEthernet", ignoreCase = true) ||
            alias.contains("WSL", ignoreCase = true)
        ) {
            return null
        }

        var primaryDns = ""
        val sizeRef = IntByReference(0)
        val first = iph.GetPerAdapterInfo(ifIndex, null, sizeRef)
        if ((first == ERROR_INSUFFICIENT_BUFFER || first == 0) && sizeRef.value in 64..65536) {
            val buf = Memory(sizeRef.value.toLong()).also { it.clear() }
            if (iph.GetPerAdapterInfo(ifIndex, buf, sizeRef) == 0 && sizeRef.value >= 40) {
                val offset = if (Native.POINTER_SIZE == 8) 24L else 16L
                val candidateDns = buf.getString(offset).trim()
                if (candidateDns.isNotEmpty() && candidateDns != "0.0.0.0" &&
                    candidateDns != "198.18.0.2" && !candidateDns.startsWith("127.") &&
                    ipv4StringToNativeInt(candidateDns) != null
                ) {
                    primaryDns = candidateDns
                }
            }
        }
        return NativeDefaultRouteInfo(
            interfaceIndex = ifIndex,
            interfaceAlias = alias,
            gatewayIp = gwIp,
            primaryDns = primaryDns
        )
    }

    fun applyIpv4BypassRoutes(entries: List<String>, gatewayIp: String? = null): String? {
        if (entries.isEmpty()) return null
        val iph = IpHlpApiNet.INSTANCE ?: return null
        val probeDest = ipv4StringToNativeInt("1.1.1.1") ?: return null
        val baseRow = Memory(56L).also { it.clear() }
        if (iph.GetBestRoute(probeDest, 0, baseRow) != 0) return null
        val detectedGwRaw = baseRow.getInt(12L)
        val gwRaw = gatewayIp?.let(::ipv4StringToNativeInt) ?: detectedGwRaw
        val gwStr = ipv4IntToString(gwRaw)
        if (gwRaw == 0 || gwStr == "0.0.0.0" || gwStr.startsWith("198.18.")) return null
        val ifIndex = baseRow.getInt(16L)
        if (ifIndex <= 0) return null
        val metric1 = baseRow.getInt(36L).coerceAtLeast(1)

        val row = Memory(56L)
        for (entry in entries) {
            val (destRaw, maskRaw) = parseIpv4RouteEntry(entry) ?: continue
            row.clear()
            row.setInt(0L, destRaw)
            row.setInt(4L, maskRaw)
            row.setInt(8L, 0) // dwForwardPolicy
            row.setInt(12L, gwRaw)
            row.setInt(16L, ifIndex)
            row.setInt(20L, 4) // MIB_IPROUTE_TYPE_INDIRECT
            row.setInt(24L, 3) // MIB_IPPROTO_NETMGMT
            row.setInt(28L, 0) // dwForwardAge
            row.setInt(32L, 0) // dwForwardNextHopAS
            row.setInt(36L, metric1)
            row.setInt(40L, -1)
            row.setInt(44L, -1)
            row.setInt(48L, -1)
            row.setInt(52L, -1)
            val rc = iph.CreateIpForwardEntry(row)
            // 0 = NO_ERROR, 5010 = ERROR_OBJECT_ALREADY_EXISTS
            if (rc != 0 && rc != 5010) {
                return null
            }
        }
        return gwStr
    }

    fun deleteIpv4BypassRoutes(entries: List<String>, gatewayIp: String): Boolean {
        if (entries.isEmpty()) return true
        val iph = IpHlpApiNet.INSTANCE ?: return false
        val gwRaw = ipv4StringToNativeInt(gatewayIp) ?: return false
        val baseRow = Memory(56L).also { it.clear() }
        val probeDest = ipv4StringToNativeInt("1.1.1.1") ?: return false
        val ifIndex = if (iph.GetBestRoute(probeDest, 0, baseRow) == 0) baseRow.getInt(16L) else 0
        val row = Memory(56L)
        var allOk = true
        for (entry in entries) {
            val (destRaw, maskRaw) = parseIpv4RouteEntry(entry) ?: continue
            row.clear()
            row.setInt(0L, destRaw)
            row.setInt(4L, maskRaw)
            row.setInt(12L, gwRaw)
            if (ifIndex > 0) row.setInt(16L, ifIndex)
            row.setInt(20L, 4)
            row.setInt(24L, 3)
            val rc = iph.DeleteIpForwardEntry(row)
            // 0 = NO_ERROR, 1168 = ERROR_NOT_FOUND
            if (rc != 0 && rc != 1168) {
                allOk = false
            }
        }
        return allOk
    }
}

/**
 * Optional event-driven Windows Kernel-Network ETW session (requires Administrator rights).
 * Consumes Microsoft-Windows-Kernel-Network `{7dd42a49-5329-4832-8dfd-43d979153a88}` metadata
 * headers (`PID` and `size` only — zero packet payload inspection).
 */
internal class WindowsEtwTrafficTracker {
    private fun interface EventRecordCallback : StdCallLibrary.StdCallCallback {
        fun onEvent(eventRecord: Pointer)
    }

    internal data class PidTotals(
        val rxBytes: AtomicLong = AtomicLong(0L),
        val txBytes: AtomicLong = AtomicLong(0L)
    )

    private val running = AtomicBoolean(false)
    private val active = AtomicBoolean(false)
    private val pidTotals = ConcurrentHashMap<Long, PidTotals>()

    @Volatile
    private var sessionHandle: Long = 0L

    @Volatile
    private var traceHandle: Long = INVALID_PROCESSTRACE_HANDLE

    @Volatile
    private var consumerThread: Thread? = null

    @Volatile
    private var callbackRef: EventRecordCallback? = null

    @Volatile
    private var loggerNameRef: Memory? = null

    val isEtwActive: Boolean get() = active.get()

    fun start(): Boolean {
        if (running.getAndSet(true)) return active.get()
        if (!WindowsWin32Net.isProcessElevated()) {
            running.set(false)
            active.set(false)
            return false
        }
        val adv = Advapi32Net.INSTANCE ?: run {
            running.set(false)
            active.set(false)
            return false
        }

        return try {
            stopExistingSessionQuietly(adv)
            val nameChars = (SESSION_NAME + "\u0000").toCharArray()
            val propsSize = 120 + nameChars.size * 2
            val props = Memory(propsSize.toLong()).also { it.clear() }
            props.setInt(0L, propsSize) // Wnode.BufferSize
            props.setInt(40L, 1) // Wnode.ClientContext = QPC
            props.setInt(44L, WNODE_FLAG_TRACED_GUID)
            props.setInt(48L, 64) // BufferSize KB
            props.setInt(52L, 4) // MinimumBuffers
            props.setInt(56L, 32) // MaximumBuffers
            props.setInt(64L, EVENT_TRACE_REAL_TIME_MODE)
            props.setInt(68L, 1) // FlushTimer 1s
            props.setInt(116L, 120) // LoggerNameOffset
            props.write(120L, nameChars, 0, nameChars.size)

            val hSessionRef = LongByReference(0L)
            val startRc = adv.StartTraceW(hSessionRef, WString(SESSION_NAME), props)
            if (startRc != 0 && startRc != ERROR_ALREADY_EXISTS) {
                LogRepository.i("[NetMon-ETW] StartTraceW declined with code=$startRc; using fallback attribution", "NetMon")
                running.set(false)
                active.set(false)
                return false
            }
            val sHandle = hSessionRef.value
            sessionHandle = sHandle

            val providerGuid = WindowsWin32Net.uuidToWin32GuidMemory(KERNEL_NETWORK_PROVIDER_GUID)
            val enableRc = adv.EnableTraceEx2(
                sHandle,
                providerGuid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                0x30L, // IPv4 (0x10) + IPv6 (0x20)
                0L,
                0,
                null
            )
            if (enableRc != 0) {
                LogRepository.w("[NetMon-ETW] EnableTraceEx2 failed rc=$enableRc", "NetMon")
                stop()
                return false
            }

            val nameMem = Memory((nameChars.size * 2).toLong()).also { it.write(0L, nameChars, 0, nameChars.size) }
            loggerNameRef = nameMem
            val cb = EventRecordCallback { rec ->
                if (!running.get()) return@EventRecordCallback
                handleEventRecord(rec)
            }
            callbackRef = cb

            // Verified x64 EVENT_TRACE_LOGFILEW size=448, ProcessTraceMode=28, EventCallback=424
            val logfile = Memory(448L).also { it.clear() }
            logfile.setPointer(8L, nameMem) // LoggerName
            logfile.setInt(28L, PROCESS_TRACE_MODE_REAL_TIME or PROCESS_TRACE_MODE_EVENT_RECORD)
            logfile.setPointer(424L, CallbackReference.getFunctionPointer(cb))

            val tHandle = adv.OpenTraceW(logfile)
            if (tHandle == INVALID_PROCESSTRACE_HANDLE || tHandle == 0L) {
                LogRepository.w("[NetMon-ETW] OpenTraceW failed", "NetMon")
                stop()
                return false
            }
            traceHandle = tHandle
            active.set(true)

            consumerThread = Thread({
                try {
                    adv.ProcessTrace(longArrayOf(tHandle), 1, null, null)
                } catch (_: Throwable) {
                } finally {
                    active.set(false)
                }
            }, "Aether-WinETW").apply {
                isDaemon = true
                start()
            }
            LogRepository.i("[NetMon-ETW] Real-time Kernel-Network trace session started", "NetMon")
            true
        } catch (t: Throwable) {
            LogRepository.w("[NetMon-ETW] Unavailable: ${t.message}", "NetMon")
            stop()
            false
        }
    }

    private fun handleEventRecord(rec: Pointer) {
        try {
            val headerPid = rec.getInt(12L).toLong() and 0xFFFFFFFFL
            val eventId = rec.getShort(40L).toInt() and 0xFFFF
            val userDataLen = rec.getShort(86L).toInt() and 0xFFFF
            val userData = rec.getPointer(96L) ?: return
            if (userDataLen < 8) return
            val isSend = eventId == 10 || eventId == 26 || eventId == 42 || eventId == 58
            val isRecv = eventId == 11 || eventId == 27 || eventId == 43 || eventId == 59
            if (!isSend && !isRecv) return
            val templatePid = userData.getInt(0L).toLong() and 0xFFFFFFFFL
            val byteSize = userData.getInt(4L).toLong() and 0xFFFFFFFFL
            if (byteSize <= 0L) return
            val pid = if (templatePid > 0L) templatePid else headerPid
            if (pidTotals.size > MAX_TRACKED_PIDS && !pidTotals.containsKey(pid)) return
            val counters = pidTotals.computeIfAbsent(pid) { PidTotals() }
            if (isSend) counters.txBytes.addAndGet(byteSize) else counters.rxBytes.addAndGet(byteSize)
        } catch (_: Throwable) {
        }
    }

    fun snapshot(): Map<Long, Pair<Long, Long>> {
        val out = HashMap<Long, Pair<Long, Long>>(pidTotals.size)
        for ((pid, c) in pidTotals) {
            out[pid] = c.rxBytes.get() to c.txBytes.get()
        }
        return out
    }

    fun pruneExitedPids(livePids: Set<Long>) {
        if (pidTotals.size <= 256 || livePids.isEmpty()) return
        val it = pidTotals.keys.iterator()
        while (it.hasNext()) {
            val k = it.next()
            if (k !in livePids) it.remove()
        }
    }

    fun resetCounters() {
        pidTotals.clear()
    }

    fun stop() {
        running.set(false)
        active.set(false)
        val adv = Advapi32Net.INSTANCE
        val tHandle = traceHandle
        traceHandle = INVALID_PROCESSTRACE_HANDLE
        if (adv != null && tHandle != INVALID_PROCESSTRACE_HANDLE && tHandle != 0L) {
            runCatching { adv.CloseTrace(tHandle) }
        }
        val sHandle = sessionHandle
        sessionHandle = 0L
        if (adv != null && sHandle != 0L) {
            runCatching { stopExistingSessionQuietly(adv) }
        }
        val t = consumerThread
        consumerThread = null
        runCatching { t?.join(500) }
        runCatching { t?.interrupt() }
        callbackRef = null
        loggerNameRef = null
    }

    private fun stopExistingSessionQuietly(adv: Advapi32Net) {
        val nameChars = (SESSION_NAME + "\u0000").toCharArray()
        val propsSize = 120 + nameChars.size * 2
        val stopProps = Memory(propsSize.toLong()).also { it.clear() }
        stopProps.setInt(0L, propsSize)
        stopProps.setInt(116L, 120)
        stopProps.write(120L, nameChars, 0, nameChars.size)
        adv.ControlTraceW(0L, WString(SESSION_NAME), stopProps, EVENT_TRACE_CONTROL_STOP)
    }

    private companion object {
        const val SESSION_NAME = "AetherSTNetMon"
        const val KERNEL_NETWORK_PROVIDER_GUID = "7dd42a49-5329-4832-8dfd-43d979153a88"
        const val WNODE_FLAG_TRACED_GUID = 0x00020000
        const val EVENT_TRACE_REAL_TIME_MODE = 0x00000100
        const val EVENT_TRACE_CONTROL_STOP = 1
        const val EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
        const val TRACE_LEVEL_INFORMATION: Byte = 4
        const val PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
        const val PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
        const val ERROR_ALREADY_EXISTS = 183
        const val INVALID_PROCESSTRACE_HANDLE = -1L
        const val MAX_TRACKED_PIDS = 1024
    }
}
