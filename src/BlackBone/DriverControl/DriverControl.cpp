#include "DriverControl.h"
#include "../Misc/Utils.h"
#include "../Misc/Trace.hpp"
#include "../Misc/DynImport.h"

#include <3rd_party/VersionApi.h>

namespace blackbone
{

// ---------------------------------------------------------------------------
// KKYUM.sys backend
//
// KKYUM is a WHQL-signed BYOVD driver that exposes an unauthenticated
// MmCopyVirtualMemory primitive. It is used here instead of the test-signed
// BlackBoneDrv*.sys so that Xenos works with TESTSIGNING OFF.
//
//   device    : \\.\KKYUM
//   service   : KKYUM
//   IOCTL     : 0x222658 WRITE / 0x22265C READ
//   request   : { ULONG pid; ULONG count; { u64 remote; u64 local; u64 size; }[count] }
//
// The driver does not execute kernel code, so only the memory / R-W based
// features are emulated. Kernel-mode injection modes that require the original
// BlackBone driver return STATUS_NOT_IMPLEMENTED.
// ---------------------------------------------------------------------------

#define KKYUM_SVC_NAME      L"KKYUM"
#define KKYUM_FILE_NAME     L"KKYUM.sys"
#define KKYUM_DEVICE_FILE   L"\\\\.\\KKYUM"

#define IOCTL_KKYUM_READ    0x22265C
#define IOCTL_KKYUM_WRITE   0x222658

#pragma pack(push, 1)
struct KKYUM_OP
{
    ULONGLONG remote;
    ULONGLONG local;
    ULONGLONG size;
};

struct KKYUM_REQ
{
    ULONG    pid;
    ULONG    count;
    KKYUM_OP ops[1];
};
#pragma pack(pop)

namespace
{
    /// <summary>
    /// Perform a single MmCopyVirtualMemory read/write through KKYUM
    /// </summary>
    NTSTATUS KkyumCopy( HANDLE driver, DWORD pid, ptr_t base, ptr_t size, PVOID buffer, bool write )
    {
        KKYUM_REQ req = { 0 };
        req.pid = pid;
        req.count = 1;
        req.ops[0].size = size;

        if (write)
        {
            req.ops[0].remote = base;
            req.ops[0].local = reinterpret_cast<ULONGLONG>(buffer);
        }
        else
        {
            req.ops[0].remote = static_cast<ULONGLONG>(base);
            req.ops[0].local = reinterpret_cast<ULONGLONG>(buffer);
        }

        DWORD bytes = 0;
        if (!DeviceIoControl( driver, write ? IOCTL_KKYUM_WRITE : IOCTL_KKYUM_READ,
                              &req, sizeof( req ), nullptr, 0, &bytes, NULL ))
        {
            return LastNtStatus();
        }

        return STATUS_SUCCESS;
    }

    /// <summary>
    /// Open a handle suitable for remote allocation/protection work
    /// </summary>
    Handle OpenVmProcess( DWORD pid )
    {
        return Handle( OpenProcess( PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                    PROCESS_QUERY_INFORMATION, FALSE, pid ) );
    }
}

DriverControl::DriverControl()
{
}

DriverControl::~DriverControl()
{
    //Unload();
}

DriverControl& DriverControl::Instance()
{
    static DriverControl instance;
    return instance;
}

/// <summary>
/// Try to load driver if it isn't loaded
/// </summary>
/// <param name="path">Path to the driver file</param>
/// <returns>Status code</returns>
NTSTATUS DriverControl::EnsureLoaded( const std::wstring& path /*= L"" */ )
{
    // Already open
    if (_hDriver)
        return STATUS_SUCCESS;

    // Try to open handle to existing driver
    _hDriver = CreateFileW(
        KKYUM_DEVICE_FILE,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, 0, NULL
        );

    if (_hDriver)
        return _loadStatus = STATUS_SUCCESS;

    // [debug] record why the device open failed
    {
        DWORD gle = GetLastError();
        NTSTATUS st = LastNtStatus();
        HANDLE dbg = CreateFileW( L"C:\\test\\dbg.txt", FILE_APPEND_DATA,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL );
        if (dbg != INVALID_HANDLE_VALUE)
        {
            char buf[160] = { 0 };
            int n = wsprintfA( buf, "open fail gle=%lu lastnt=0x%08X\n", gle, st );
            DWORD written = 0;
            WriteFile( dbg, buf, n, &written, NULL );
            CloseHandle( dbg );
        }
    }

    // Start new instance
    return Reload( path );
}

/// <summary>
/// Reload driver
/// </summary>
/// <param name="path">Path to the driver file</param>
/// <returns>Status code</returns>
NTSTATUS DriverControl::Reload( std::wstring path /*= L"" */ )
{
    Unload();

    // Use default path
    if (path.empty())
        path = Utils::GetExeDirectory() + L"\\" + KKYUM_FILE_NAME;

    _loadStatus = LoadDriver( KKYUM_SVC_NAME, path );
    if (!NT_SUCCESS( _loadStatus ))
    {
        BLACKBONE_TRACE( L"Failed to load driver %ls. Status 0x%X", path.c_str(), _loadStatus );
        return _loadStatus;
    }

    _hDriver = CreateFileW(
        KKYUM_DEVICE_FILE,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, 0, NULL
        );

    if (!_hDriver)
    {
        _loadStatus = LastNtStatus();
        BLACKBONE_TRACE( L"Failed to open driver handle. Status 0x%X", _loadStatus );
        return _loadStatus;
    }

    return _loadStatus;
}

/// <summary>
/// Unload driver
/// </summary>
/// <returns>Status code</returns>
NTSTATUS DriverControl::Unload()
{
    _hDriver.reset();
    return UnloadDriver( KKYUM_SVC_NAME );
}

/// <summary>
/// Maps target process memory into current process (not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::MapMemory( DWORD /*pid*/, const std::wstring& /*pipeName*/, bool /*mapSections*/, MapMemoryResult& /*result*/ )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Maps single memory region into current process (not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::MapMemoryRegion( DWORD /*pid*/, ptr_t /*base*/, uint32_t /*size*/, MapMemoryRegionResult& /*result*/ )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Unmap memory of the target process from current (not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::UnmapMemory( DWORD /*pid*/ )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Unmap single memory region (not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::UnmapMemoryRegion( DWORD /*pid*/, ptr_t /*base*/, uint32_t /*size*/ )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Disable DEP for process (no-op with KKYUM)
/// </summary>
NTSTATUS DriverControl::DisableDEP( DWORD /*pid*/ )
{
    return STATUS_SUCCESS;
}

/// <summary>
/// Change process protection flag (no-op with KKYUM)
/// </summary>
NTSTATUS DriverControl::ProtectProcess(
    DWORD /*pid*/,
    PolicyOpt /*protection*/,
    PolicyOpt /*dynamicCode*/,
    PolicyOpt /*binarySignature*/
    )
{
    return STATUS_SUCCESS;
}

/// <summary>
/// Change handle access rights (no-op with KKYUM; R/W goes through the driver)
/// </summary>
NTSTATUS DriverControl::PromoteHandle( DWORD /*pid*/, HANDLE /*handle*/, DWORD /*access*/ )
{
    return STATUS_SUCCESS;
}

/// <summary>
/// Allocate virtual memory (via remote VirtualAllocEx)
/// </summary>
NTSTATUS DriverControl::AllocateMem( DWORD pid, ptr_t& base, ptr_t& size, DWORD type, DWORD protection, bool /*physical*/ )
{
    Handle process = OpenVmProcess( pid );
    if (!process)
        return LastNtStatus();

    PVOID result = VirtualAllocEx( process, reinterpret_cast<PVOID>(base), size, type, protection );
    if (!result)
    {
        size = base = 0;
        return LastNtStatus();
    }

    base = reinterpret_cast<ptr_t>(result);
    return STATUS_SUCCESS;
}

/// <summary>
/// Free virtual memory (via remote VirtualFreeEx)
/// </summary>
NTSTATUS DriverControl::FreeMem( DWORD pid, ptr_t base, ptr_t size, DWORD type )
{
    Handle process = OpenVmProcess( pid );
    if (!process)
        return LastNtStatus();

    if (!VirtualFreeEx( process, reinterpret_cast<PVOID>(base), size, type ))
        return LastNtStatus();

    return STATUS_SUCCESS;
}

/// <summary>
/// Read process memory (through KKYUM MmCopyVirtualMemory)
/// </summary>
NTSTATUS DriverControl::ReadMem( DWORD pid, ptr_t base, ptr_t size, PVOID buffer )
{
    if (_hDriver == INVALID_HANDLE_VALUE)
        return STATUS_DEVICE_DOES_NOT_EXIST;

    return KkyumCopy( _hDriver, pid, base, size, buffer, false );
}

/// <summary>
/// Write process memory (through KKYUM MmCopyVirtualMemory)
/// </summary>
NTSTATUS DriverControl::WriteMem( DWORD pid, ptr_t base, ptr_t size, PVOID buffer )
{
    if (_hDriver == INVALID_HANDLE_VALUE)
        return STATUS_DEVICE_DOES_NOT_EXIST;

    return KkyumCopy( _hDriver, pid, base, size, buffer, true );
}

/// <summary>
/// Change memory protection (via remote VirtualProtectEx)
/// </summary>
NTSTATUS DriverControl::ProtectMem( DWORD pid, ptr_t base, ptr_t size, DWORD protection )
{
    Handle process = OpenVmProcess( pid );
    if (!process)
        return LastNtStatus();

    DWORD old = 0;
    if (!VirtualProtectEx( process, reinterpret_cast<PVOID>(base), size, protection, &old ))
        return LastNtStatus();

    return STATUS_SUCCESS;
}

/// <summary>
/// Inject DLL into arbitrary process (kernel injection, not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::InjectDll(
    DWORD /*pid*/,
    const std::wstring& /*path*/,
    InjectType /*itype*/,
    uint32_t /*initRVA*/,
    const std::wstring& /*initArg*/,
    bool /*unlink*/,
    bool /*erasePE*/,
    bool /*wait*/
    )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Manually map PE image (kernel mapping, not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::MmapDll(
    DWORD /*pid*/,
    const std::wstring& /*path*/,
    KMmapFlags /*flags*/,
    uint32_t /*initRVA*/,
    const std::wstring& /*initArg*/
    )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Manually map PE image (memory block variant, not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::MmapDll(
    DWORD /*pid*/,
    void* /*address*/,
    uint32_t /*size*/,
    bool /*asImage*/,
    KMmapFlags /*flags*/,
    uint32_t /*initRVA*/,
    const std::wstring& /*initArg*/
    )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Manually map another system driver into system space (not available with KKYUM)
/// </summary>
NTSTATUS DriverControl::MMapDriver( const std::wstring& /*path*/ )
{
    return STATUS_NOT_IMPLEMENTED;
}

/// <summary>
/// Make VAD region appear as PAGE_NO_ACCESS (no-op with KKYUM)
/// </summary>
NTSTATUS DriverControl::ConcealVAD( DWORD /*pid*/, ptr_t /*base*/, uint32_t /*size*/ )
{
    return STATUS_SUCCESS;
}

/// <summary>
/// Unlink process handle table (no-op with KKYUM)
/// </summary>
NTSTATUS DriverControl::UnlinkHandleTable( DWORD /*pid*/ )
{
    return STATUS_SUCCESS;
}

/// <summary>
/// Enumerate committed, accessible, non-guarded memory regions (via VirtualQueryEx)
/// </summary>
NTSTATUS DriverControl::EnumMemoryRegions( DWORD pid, std::vector<MEMORY_BASIC_INFORMATION64>& regions )
{
    if (_hDriver == INVALID_HANDLE_VALUE)
        return STATUS_DEVICE_DOES_NOT_EXIST;

    Handle process = OpenVmProcess( pid );
    if (!process)
        return LastNtStatus();

    regions.clear();

    MEMORY_BASIC_INFORMATION mbi = { 0 };
    ptr_t address = 0;

    while (VirtualQueryEx( process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof( mbi ) ) == sizeof( mbi ))
    {
        MEMORY_BASIC_INFORMATION64 entry = { 0 };
        entry.AllocationBase = reinterpret_cast<ULONGLONG>(mbi.AllocationBase);
        entry.AllocationProtect = mbi.AllocationProtect;
        entry.BaseAddress = reinterpret_cast<ULONGLONG>(mbi.BaseAddress);
        entry.Protect = mbi.Protect;
        entry.RegionSize = mbi.RegionSize;
        entry.State = mbi.State;
        entry.Type = mbi.Type;
        regions.push_back( entry );

        ptr_t next = reinterpret_cast<ptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= address)
            break;
        address = next;
    }

    return STATUS_SUCCESS;
}

/// <summary>
/// Load arbitrary driver
/// </summary>
/// <param name="svcName">Driver service name</param>
/// <param name="path">Driver file path</param>
/// <returns>Status</returns>
NTSTATUS DriverControl::LoadDriver( const std::wstring& svcName, const std::wstring& path )
{
    UNICODE_STRING Ustr;

    // If no file provided, try to start existing service
    if (!path.empty() && PrepareDriverRegEntry( svcName, path ) != 0)
        return LastNtStatus();

    std::wstring regPath = L"\\registry\\machine\\SYSTEM\\CurrentControlSet\\Services\\" + svcName;
    SAFE_CALL( RtlInitUnicodeString, &Ustr, regPath.c_str() );

    return SAFE_NATIVE_CALL( NtLoadDriver, &Ustr );
}

/// <summary>
/// Unload arbitrary driver
/// </summary>
/// <param name="svcName">Driver service name</param>
/// <returns>Status</returns>
NTSTATUS DriverControl::UnloadDriver( const std::wstring& svcName )
{
    UNICODE_STRING Ustr = { 0 };

    std::wstring regPath = L"\\registry\\machine\\SYSTEM\\CurrentControlSet\\Services\\" + svcName;
    SAFE_CALL( RtlInitUnicodeString, &Ustr, regPath.c_str() );

    // Remove previously loaded instance, if any
    NTSTATUS status = SAFE_NATIVE_CALL( NtUnloadDriver, &Ustr );
    SHDeleteKeyW( HKEY_LOCAL_MACHINE, (L"SYSTEM\\CurrentControlSet\\Services\\" + svcName).c_str() );

    return status;
}

/// <summary>
/// Fill minimal required driver registry entry
/// </summary>
/// <param name="svcName">Driver service name</param>
/// <param name="path">Driver path</param>
/// <returns>Status code</returns>
LSTATUS DriverControl::PrepareDriverRegEntry( const std::wstring& svcName, const std::wstring& path )
{
    RegHandle svcRoot, svcKey;
    DWORD dwType = 1;
    LSTATUS status = 0;
    WCHAR wszLocalPath[MAX_PATH] = { 0 };

    swprintf_s( wszLocalPath, ARRAYSIZE( wszLocalPath ), L"\\??\\%s", path.c_str() );

    status = RegOpenKeyW( HKEY_LOCAL_MACHINE, L"system\\CurrentControlSet\\Services", &svcRoot );
    if (status)
        return status;

    status = RegCreateKeyW( svcRoot, svcName.c_str(), &svcKey );
    if (status)
        return status;

    status = RegSetValueExW(
        svcKey, L"ImagePath", 0, REG_SZ, 
        reinterpret_cast<const BYTE*>(wszLocalPath),
        static_cast<DWORD>(sizeof( WCHAR )* (wcslen( wszLocalPath ) + 1))
        );

    if (status)
        return status;

    return RegSetValueExW( svcKey, L"Type", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&dwType), sizeof( dwType ) );
}

}
