/*
 * Placeholder for the provider functions
 *
 * Copyright (c) 2019 Virtuozzo International GmbH
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met :
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and / or other materials provided with the distribution.
 * 3. Neither the names of the copyright holders nor the names of their contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.   NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER    CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING    ANY WAY
 *     OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "precomp.h"
#include "viosocklib.h"

#if defined(EVENT_TRACING)
#include "viosocklib.tmh"
#endif

volatile LONG g_StartupRef = 0;
WSAPROTOCOL_INFOW g_ProtocolInfo;
WSPUPCALLTABLE g_UpcallTable;

#define VIOSOCK_PROTOCOL L"Virtio Vsock Protocol"

C_ASSERT(sizeof(VIOSOCK_PROTOCOL) / sizeof(VIOSOCK_PROTOCOL[0]) <= 0xFF);

         int WspError(      LPINT lpErrno,      INT Errno)
{
    *lpErrno = Errno;
    return SOCKET_ERROR;
}

#define WSP_ERROR(err) WspError(lpErrno, (err))

                      int        WSPStartup(     WORD wVersionRequested,
                                                 LPWSPDATA lpWSPData,
                                                 LPWSAPROTOCOL_INFOW lpProtocolInfo,
                                                 WSPUPCALLTABLE UpcallTable,
                                                  LPWSPPROC_TABLE lpProcTable)
{
    TraceEvents(TRACE_LEVEL_INFORMATION, DBG_INIT, "--> %s\n", __FUNCTION__);

    /* Make sure that the version requested is >= 2.2.  */
    if ((LOBYTE(wVersionRequested) < 2) || ((LOBYTE(wVersionRequested) == 2) && (HIBYTE(wVersionRequested) < 2)))
    {
        return WSAVERNOTSUPPORTED;
    }

    if (lpWSPData == NULL || lpProcTable == NULL)
    {
        return WSAEFAULT;
    }

    /* Since we only support 2.2, set both wVersion and  */
    /* wHighVersion to 2.2.                              */

    lpWSPData->wVersion = MAKEWORD(2, 2);
    lpWSPData->wHighVersion = MAKEWORD(2, 2);

    _ASSERT(g_StartupRef >= 0);
    if (InterlockedIncrement(&g_StartupRef) == 1)
    {
        memcpy(&g_ProtocolInfo, lpProtocolInfo, sizeof(g_ProtocolInfo));
        g_UpcallTable = UpcallTable;
    }

    StringCbCopy(lpWSPData->szDescription,
                 sizeof(lpWSPData->szDescription) - sizeof(lpWSPData->szDescription[0]),
                 VIOSOCK_PROTOCOL);

    memset(lpProcTable, 0, sizeof(*lpProcTable));

    lpProcTable->lpWSPAccept = VIOSockAccept;
    lpProcTable->lpWSPAddressToString = VIOSockAddressToString;
    lpProcTable->lpWSPAsyncSelect = VIOSockAsyncSelect;
    lpProcTable->lpWSPBind = VIOSockBind;
    lpProcTable->lpWSPCancelBlockingCall = VIOSockCancelBlockingCall;
    lpProcTable->lpWSPCleanup = VIOSockCleanup;
    lpProcTable->lpWSPCloseSocket = VIOSockCloseSocket;
    lpProcTable->lpWSPConnect = VIOSockConnect;
    lpProcTable->lpWSPDuplicateSocket = VIOSockDuplicateSocket;
    lpProcTable->lpWSPEnumNetworkEvents = VIOSockEnumNetworkEvents;
    lpProcTable->lpWSPEventSelect = VIOSockEventSelect;
    lpProcTable->lpWSPGetOverlappedResult = VIOSockGetOverlappedResult;
    lpProcTable->lpWSPGetPeerName = VIOSockGetPeerName;
    lpProcTable->lpWSPGetSockName = VIOSockGetSockName;
    lpProcTable->lpWSPGetSockOpt = VIOSockGetSockOpt;
    lpProcTable->lpWSPGetQOSByName = VIOSockGetQOSByName;
    lpProcTable->lpWSPIoctl = VIOSockIoctl;
    lpProcTable->lpWSPJoinLeaf = VIOSockJoinLeaf;
    lpProcTable->lpWSPListen = VIOSockListen;
    lpProcTable->lpWSPRecv = VIOSockRecv;
    lpProcTable->lpWSPRecvDisconnect = VIOSockRecvDisconnect;
    lpProcTable->lpWSPRecvFrom = VIOSockRecvFrom;
    lpProcTable->lpWSPSelect = VIOSockSelect;
    lpProcTable->lpWSPSend = VIOSockSend;
    lpProcTable->lpWSPSendDisconnect = VIOSockSendDisconnect;
    lpProcTable->lpWSPSendTo = VIOSockSendTo;
    lpProcTable->lpWSPSetSockOpt = VIOSockSetSockOpt;
    lpProcTable->lpWSPShutdown = VIOSockShutdown;
    lpProcTable->lpWSPSocket = VIOSockSocket;
    lpProcTable->lpWSPStringToAddress = VIOSockStringToAddress;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_INIT, "<-- %s\n", __FUNCTION__);

    return ERROR_SUCCESS;
}

                      SOCKET        VIOSockAccept(     SOCKET s,
                                                                                     
                                                                                      struct sockaddr     *addr,
                                                              LPINT addrlen,
                                                           LPCONDITIONPROC lpfnCondition,
                                                           DWORD_PTR dwCallbackData,
                                                        LPINT lpErrno)
{
    HANDLE hFile;
    VIRTIO_VSOCK_PARAMS SocketParams = {0};

    UNREFERENCED_PARAMETER(lpfnCondition);
    UNREFERENCED_PARAMETER(dwCallbackData);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    if (addr && addrlen && *addrlen < sizeof(SOCKADDR_VM))
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid addrlen\n");
        *lpErrno = WSAEFAULT;
        return INVALID_SOCKET;
    }

    if (s == 0 || s == INVALID_SOCKET)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid listen socket\n");
        *lpErrno = WSAENOTSOCK;
        return INVALID_SOCKET;
    }

    SocketParams.Socket = s;

    hFile = VIOSockCreateFile(&SocketParams, lpErrno);
    if (INVALID_HANDLE_VALUE == hFile)
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockOpenFile failed: %u\n", *lpErrno);
        return INVALID_SOCKET;
    }

    s = g_UpcallTable.lpWPUModifyIFSHandle(g_ProtocolInfo.dwCatalogEntryId, (SOCKET)hFile, lpErrno);
    if (INVALID_SOCKET == s)
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "g_UpcallTable.lpWPUModifyIFSHandle failed: %u\n", *lpErrno);
        CloseHandle(hFile);
    }
    else if (addr && addrlen)
    {
        if (VIOSockGetPeerName(s, addr, addrlen, lpErrno) != ERROR_SUCCESS)
        {
            TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockGetPeerName failed: %u\n", *lpErrno);
            s = INVALID_SOCKET;
            CloseHandle(hFile);
        }
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return s;
}

int        VIOSockAddressToString(                                  LPSOCKADDR lpsaAddress,
                                       DWORD dwAddressLength,
                                           LPWSAPROTOCOL_INFOW lpProtocolInfo,
                                                                           
                                                                            LPWSTR lpszAddressString,
                                          LPDWORD lpdwAddressStringLength,
                                        LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(lpsaAddress);
    UNREFERENCED_PARAMETER(dwAddressLength);
    UNREFERENCED_PARAMETER(lpProtocolInfo);
    UNREFERENCED_PARAMETER(lpszAddressString);
    UNREFERENCED_PARAMETER(lpdwAddressStringLength);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int       
VIOSockAsyncSelect(     SOCKET s,      HWND hWnd,      unsigned int wMsg,      long lEvent,       LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(hWnd);
    UNREFERENCED_PARAMETER(wMsg);
    UNREFERENCED_PARAMETER(lEvent);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int        VIOSockBind(     SOCKET s,
                                                 const struct sockaddr     *name,
                            int namelen,
                             LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (namelen < sizeof(SOCKADDR_VM))
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid namelen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!name)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid name\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_BIND, (PVOID)name, (DWORD)namelen, NULL, 0, NULL, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockCancelBlockingCall(      LPINT lpErrno)
{
    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int        VIOSockCleanup(      LPINT lpErrno)
{
    int iRes = 0;

    *lpErrno = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_INFORMATION, DBG_INIT, "--> %s\n", __FUNCTION__);

    LONG lRef = InterlockedDecrement(&g_StartupRef);
    if (lRef < 0)
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_INIT, "Invalid g_StartupRef value: %d\n", lRef);

        *lpErrno = WSANOTINITIALISED;
        iRes = -1;
    }

    TraceEvents(TRACE_LEVEL_INFORMATION, DBG_INIT, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockCloseSocket(     SOCKET s,       LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    *lpErrno = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!CloseHandle((HANDLE)s))
    {
        *lpErrno = WSAENOTSOCK;
        iRes = SOCKET_ERROR;
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "CloseHandle failed, socket: %p, error: %d\n", (PVOID)s, *lpErrno);
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockConnect(     SOCKET s,
                                                    const struct sockaddr     *name,
                               int namelen,
                                   LPWSABUF lpCallerData,
                                    LPWSABUF lpCalleeData,
                                   LPQOS lpSQOS,
                                   LPQOS lpGQOS,
                                LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    UNREFERENCED_PARAMETER(lpCallerData);
    UNREFERENCED_PARAMETER(lpCalleeData);
    UNREFERENCED_PARAMETER(lpSQOS);
    UNREFERENCED_PARAMETER(lpGQOS);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (namelen < sizeof(SOCKADDR_VM))
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid namelen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!name)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid name\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_CONNECT, (PVOID)name, (DWORD)namelen, NULL, 0, NULL, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockDuplicateSocket(     SOCKET s,
                                       DWORD dwProcessId,
                                        LPWSAPROTOCOL_INFOW lpProtocolInfo,
                                        LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(dwProcessId);
    UNREFERENCED_PARAMETER(lpProtocolInfo);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int        VIOSockEnumNetworkEvents(     SOCKET s,
                                         WSAEVENT hEventObject,
                                          LPWSANETWORKEVENTS lpNetworkEvents,
                                          LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    DWORD dwBytesReturned;
    ULONGLONG ulEvent = (ULONG_PTR)hEventObject;
    VIRTIO_VSOCK_NETWORK_EVENTS NetEvents = {0};

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!VIOSockDeviceControl(s,
                              IOCTL_SOCKET_ENUM_NET_EVENTS,
                              (PVOID)&ulEvent,
                              (DWORD)sizeof(ulEvent),
                              &NetEvents,
                              sizeof(NetEvents),
                              &dwBytesReturned,
                              lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }
    else if (dwBytesReturned != sizeof(NetEvents))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "Invalid output len: %d\n", dwBytesReturned);
        iRes = WSP_ERROR(WSAEINVAL);
    }
    else
    {
        DWORD i;
        lpNetworkEvents->lNetworkEvents = NetEvents.NetworkEvents;
        for (i = 0; i < FD_MAX_EVENTS; ++i)
        {
            if (NetEvents.NetworkEvents & 1)
            {
                lpNetworkEvents->iErrorCode[i] = NtStatusToWsaError(NetEvents.Status[i]);
            }
            else
            {
                lpNetworkEvents->iErrorCode[i] = ERROR_SUCCESS;
            }

            NetEvents.NetworkEvents >>= 1;
        }
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockEventSelect(     SOCKET s,
                                       WSAEVENT hEventObject,
                                   long lNetworkEvents,
                                    LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    VIRTIO_VSOCK_EVENT_SELECT EventSelect;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    EventSelect.hEventObject = (ULONG_PTR)hEventObject;
    EventSelect.lNetworkEvents = lNetworkEvents;

    if (!VIOSockDeviceControl(s,
                              IOCTL_SOCKET_EVENT_SELECT,
                              &EventSelect,
                              (DWORD)sizeof(EventSelect),
                              NULL,
                              0,
                              NULL,
                              lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

BOOL        VIOSockGetOverlappedResult(     SOCKET s,
                                            LPWSAOVERLAPPED lpOverlapped,
                                             LPDWORD lpcbTransfer,
                                            BOOL fWait,
                                             LPDWORD lpdwFlags,
                                             LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(lpOverlapped);
    UNREFERENCED_PARAMETER(lpcbTransfer);
    UNREFERENCED_PARAMETER(fWait);
    UNREFERENCED_PARAMETER(lpdwFlags);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    *lpErrno = WSAEOPNOTSUPP;
    return FALSE;
}

int        VIOSockGetPeerName(     SOCKET s,
                                                                        struct sockaddr     *name,
                                      LPINT namelen,
                                    LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!namelen || *namelen < sizeof(SOCKADDR_VM))
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid namelen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!name)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid name\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_GET_PEER_NAME, NULL, 0, (PVOID)name, *namelen, (LPDWORD)namelen, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockGetSockName(     SOCKET s,
                                                                        struct sockaddr     *name,
                                      LPINT namelen,
                                    LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!namelen || *namelen < sizeof(SOCKADDR_VM))
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid namelen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!name)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid name\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_GET_SOCK_NAME, NULL, 0, (PVOID)name, *namelen, (LPDWORD)namelen, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockGetSockOpt(     SOCKET s,
                                  int level,
                                  int optname,
                                                         char     *optval,
                                     LPINT optlen,
                                   LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    VIRTIO_VSOCK_OPT Opt = {0};
    DWORD dwBytesReturned;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!optlen)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid optlen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!optval)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid optval\n");
        return WSP_ERROR(WSAEFAULT);
    }

    Opt.level = level;
    Opt.optname = optname;
    Opt.optval = (ULONGLONG)optval;
    Opt.optlen = *optlen;

    if (!VIOSockDeviceControl(s,
                              IOCTL_SOCKET_GET_SOCK_OPT,
                              &Opt,
                              sizeof(Opt),
                              &Opt,
                              sizeof(Opt),
                              &dwBytesReturned,
                              lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }
    else if (dwBytesReturned == sizeof(Opt))
    {
        *optlen = Opt.optlen;
    }
    else
    {
        iRes = WSP_ERROR(WSAEINVAL);
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

BOOL        VIOSockGetQOSByName(     SOCKET s,      LPWSABUF lpQOSName,       LPQOS lpQOS,       LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(s);
    UNREFERENCED_PARAMETER(lpQOSName);
    UNREFERENCED_PARAMETER(lpQOS);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    *lpErrno = WSAEOPNOTSUPP;
    return FALSE;
}

int        VIOSockIoctl(     SOCKET s,
                             DWORD dwIoControlCode,
                                                         LPVOID lpvInBuffer,
                             DWORD cbInBuffer,
                                                                                   LPVOID lpvOutBuffer,
                             DWORD cbOutBuffer,
                              LPDWORD lpcbBytesReturned,
                                    LPWSAOVERLAPPED lpOverlapped,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine,
                                 LPWSATHREADID lpThreadId,
                              LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    VIRTIO_VSOCK_IOCTL_IN InParams;

    UNREFERENCED_PARAMETER(lpThreadId);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (cbInBuffer && !lpvInBuffer)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid lpvInBuffer\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (cbOutBuffer && !lpvOutBuffer)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid lpvOutBuffer\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!lpcbBytesReturned)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid lpcbBytesReturned\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (lpOverlapped || lpCompletionRoutine)
    {
        TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "Overlapped sockets not supported\n");
        return WSP_ERROR(WSAEOPNOTSUPP);
    }

    if (dwIoControlCode == SIO_BSP_HANDLE ||
        //        dwIoControlCode == SIO_BSP_HANDLE_POLL ||
        dwIoControlCode == SIO_BSP_HANDLE_SELECT)
    {
        if (cbOutBuffer >= sizeof(s))
        {
            *(SOCKET *)lpvOutBuffer = s;
            *lpcbBytesReturned = sizeof(s);
            return ERROR_SUCCESS;
        }
        else
        {
            return WSP_ERROR(WSAEFAULT);
        }
    }

    InParams.dwIoControlCode = dwIoControlCode;
    InParams.lpvInBuffer = (ULONGLONG)lpvInBuffer;
    InParams.cbInBuffer = cbInBuffer;

    if (!VIOSockDeviceControl(s,
                              IOCTL_SOCKET_IOCTL,
                              &InParams,
                              sizeof(InParams),
                              lpvOutBuffer,
                              cbOutBuffer,
                              lpcbBytesReturned,
                              lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

                      SOCKET        VIOSockJoinLeaf(     SOCKET s,
                                                                              const struct sockaddr     *name,
                                                         int namelen,
                                                             LPWSABUF lpCallerData,
                                                              LPWSABUF lpCalleeData,
                                                             LPQOS lpSQOS,
                                                             LPQOS lpGQOS,
                                                         DWORD dwFlags,
                                                          LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(name);
    UNREFERENCED_PARAMETER(namelen);
    UNREFERENCED_PARAMETER(lpCallerData);
    UNREFERENCED_PARAMETER(lpCalleeData);
    UNREFERENCED_PARAMETER(lpSQOS);
    UNREFERENCED_PARAMETER(lpGQOS);
    UNREFERENCED_PARAMETER(dwFlags);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    *lpErrno = WSAEOPNOTSUPP;
    return INVALID_SOCKET;
}

int        VIOSockListen(     SOCKET s,      int backlog,       LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_LISTEN, &backlog, (DWORD)sizeof(backlog), NULL, 0, NULL, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockRecv(     SOCKET s,
                                                 LPWSABUF lpBuffers,
                            DWORD dwBufferCount,
                                 LPDWORD lpNumberOfBytesRecvd,
                               LPDWORD lpFlags,
                                   LPWSAOVERLAPPED lpOverlapped,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine,
                                LPWSATHREADID lpThreadId,
                             LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    DWORD i, dwNumberOfBytesRecvd = 0;

    UNREFERENCED_PARAMETER(lpFlags);
    UNREFERENCED_PARAMETER(lpThreadId);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (lpNumberOfBytesRecvd)
    {
        *lpNumberOfBytesRecvd = 0;
    }

    if (lpOverlapped || lpCompletionRoutine)
    {
        TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "Overlapped sockets not supported\n");
        return WSP_ERROR(WSAEOPNOTSUPP);
    }

    if (!lpBuffers)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid lpBuffers\n");
        return WSP_ERROR(WSAEFAULT);
    }

    for (i = 0; i < dwBufferCount; ++i)
    {
        DWORD dwNumberOfBytesRead;
        if (*lpFlags)
        {
            VIRTIO_VSOCK_READ_PARAMS ReadParams;
            ReadParams.Flags = *lpFlags;

            if (!VIOSockDeviceControl(s,
                                      IOCTL_SOCKET_READ,
                                      &ReadParams,
                                      (DWORD)sizeof(ReadParams),
                                      lpBuffers[i].buf,
                                      lpBuffers[i].len,
                                      &dwNumberOfBytesRead,
                                      lpErrno))
            {
                TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
                iRes = SOCKET_ERROR;
                break;
            }
        }
        else if (!VIOSockReadFile(s, lpBuffers[i].buf, lpBuffers[i].len, &dwNumberOfBytesRead, lpErrno))
        {
            TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockReadFile failed: %d\n", *lpErrno);
            iRes = SOCKET_ERROR;
            break;
        }

        dwNumberOfBytesRecvd += dwNumberOfBytesRead;
        if (dwNumberOfBytesRead != lpBuffers[i].len)
        {
            break;
        }
    }

    if (lpNumberOfBytesRecvd)
    {
        *lpNumberOfBytesRecvd = dwNumberOfBytesRecvd;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockRecvDisconnect(     SOCKET s,          LPWSABUF lpInboundDisconnectData,       LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(lpInboundDisconnectData);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int        VIOSockRecvFrom(     SOCKET s,
                                                     LPWSABUF lpBuffers,
                                DWORD dwBufferCount,
                                     LPDWORD lpNumberOfBytesRecvd,
                                   LPDWORD lpFlags,
                                                                             struct sockaddr     *lpFrom,
                                       LPINT lpFromlen,
                                       LPWSAOVERLAPPED lpOverlapped,
                                    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine,
                                    LPWSATHREADID lpThreadId,
                                 LPINT lpErrno)
{
    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (lpFromlen)
    {
                                         ;
        if (VIOSockGetPeerName(s, lpFrom, lpFromlen, lpErrno) == SOCKET_ERROR)
        {
            TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockGetPeerName failed: %u\n", *lpErrno);
            return SOCKET_ERROR;
        }
    }

    return VIOSockRecv(s,
                       lpBuffers,
                       dwBufferCount,
                       lpNumberOfBytesRecvd,
                       lpFlags,
                       lpOverlapped,
                       lpCompletionRoutine,
                       lpThreadId,
                       lpErrno);
}

static int CopyFromFdSet(      VIRTIO_VSOCK_FD_SET *Dst,          fd_set *Src)
{
    UINT i;

    Dst->fd_count = 0;
    if (!Src)
    {
        return 0;
    }

    if (Src->fd_count > FD_SETSIZE)
    {
        return SOCKET_ERROR;
    }

    Dst->fd_count = Src->fd_count;
    for (i = 0; i < Dst->fd_count; ++i)
    {
        Dst->fd_array[i] = (ULONGLONG)(ULONG_PTR)Src->fd_array[i];
    }

    return Dst->fd_count;
}

static int CopyToFdSet(          fd_set *Dst,      VIRTIO_VSOCK_FD_SET *Src)
{
    UINT i;

    if (!Dst)
    {
        return 0;
    }

    _ASSERT(Src->fd_count <= FD_SETSIZE && Src->fd_count <= Dst->fd_count);

    Dst->fd_count = Src->fd_count;
    for (i = 0; i < Dst->fd_count; ++i)
    {
        Dst->fd_array[i] = (SOCKET)(ULONG_PTR)Src->fd_array[i];
    }

    return Dst->fd_count;
}

int        VIOSockSelect(     int nfds,
                                     fd_set     *readfds,
                                     fd_set     *writefds,
                                     fd_set     *exceptfds,
                                  const struct timeval     *timeout,
                               LPINT lpErrno)
{
    int iRes = 0, iReadCount, iWriteCount, iExceptCount;
    VIRTIO_VSOCK_SELECT Select = {0};
    HANDLE hFile;
    DWORD dwBytesReturned;

    UNREFERENCED_PARAMETER(nfds);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    if (!readfds && !writefds && !exceptfds)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "All three descriptor parameters are NULL\n");
        return WSP_ERROR(WSAEINVAL);
    }

    iReadCount = CopyFromFdSet(&Select.Fdss[FDSET_READ], readfds);
    if (iReadCount == SOCKET_ERROR)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid readfds parameter\n");
        return WSP_ERROR(WSAEFAULT);
    }

    iWriteCount = CopyFromFdSet(&Select.Fdss[FDSET_WRITE], writefds);
    if (iWriteCount == SOCKET_ERROR)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid writefds parameter\n");
        return WSP_ERROR(WSAEFAULT);
    }

    iExceptCount = CopyFromFdSet(&Select.Fdss[FDSET_EXCPT], exceptfds);
    if (iExceptCount == SOCKET_ERROR)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid exceptfds parameter\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if ((iReadCount + iWriteCount + iExceptCount) > FD_SETSIZE)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Input set is too large\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (timeout)
    {
        // timeout in 100-ns intervals
        Select.Timeout = (SEC_TO_NANO((LONGLONG)timeout->tv_sec) + USEC_TO_NANO(timeout->tv_usec));
    }
    else
    {
        Select.Timeout = (LONGLONG)-1;
    }

    hFile = VIOSockCreateFile(NULL, lpErrno);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        if (!VIOSockDeviceControl((SOCKET)hFile,
                                  IOCTL_SELECT,
                                  &Select,
                                  sizeof(Select),
                                  &Select,
                                  sizeof(Select),
                                  &dwBytesReturned,
                                  lpErrno))
        {
            if (*lpErrno == WSAETIMEDOUT)
            {
                TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "VIOSockDeviceControl timed out\n");
            }
            else
            {
                iRes = SOCKET_ERROR;
                TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
            }
        }
        else if (dwBytesReturned == sizeof(Select))
        {
            iRes = CopyToFdSet(readfds, &Select.Fdss[FDSET_READ]) + CopyToFdSet(writefds, &Select.Fdss[FDSET_WRITE]) +
                   CopyToFdSet(exceptfds, &Select.Fdss[FDSET_EXCPT]);
        }
        else
        {
            TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "Invalid output len: %u\n", dwBytesReturned);
            iRes = WSP_ERROR(WSAEINVAL);
        }

        CloseHandle(hFile);
    }
    else
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockCreateFile failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockSend(     SOCKET s,
                                                 LPWSABUF lpBuffers,
                            DWORD dwBufferCount,
                                 LPDWORD lpNumberOfBytesSent,
                            DWORD dwFlags,
                                   LPWSAOVERLAPPED lpOverlapped,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine,
                                LPWSATHREADID lpThreadId,
                             LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    DWORD i, dwNumberOfBytesSent = 0;

    UNREFERENCED_PARAMETER(dwFlags);
    UNREFERENCED_PARAMETER(lpThreadId);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (lpNumberOfBytesSent)
    {
        *lpNumberOfBytesSent = 0;
    }

    if (lpOverlapped || lpCompletionRoutine)
    {
        TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "Overlapped sockets not supported\n");
        return WSP_ERROR(WSAEOPNOTSUPP);
    }

    if (!lpBuffers)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid lpBuffers\n");
        return WSP_ERROR(WSAEFAULT);
    }

    for (i = 0; i < dwBufferCount; ++i)
    {
        DWORD dwNumberOfBytesWritten;

        if (!VIOSockWriteFile(s, lpBuffers[i].buf, lpBuffers[i].len, &dwNumberOfBytesWritten, lpErrno))
        {
            TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockWriteFile failed: %d\n", *lpErrno);
            iRes = SOCKET_ERROR;
            break;
        }

        dwNumberOfBytesSent += dwNumberOfBytesWritten;
        if (dwNumberOfBytesWritten != lpBuffers[i].len)
        {
            break;
        }
    }

    if (lpNumberOfBytesSent)
    {
        *lpNumberOfBytesSent = dwNumberOfBytesSent;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockSendDisconnect(     SOCKET s,          LPWSABUF lpOutboundDisconnectData,       LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(lpOutboundDisconnectData);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    return WSP_ERROR(WSAEOPNOTSUPP);
}

int        VIOSockSendTo(     SOCKET s,
                                                   LPWSABUF lpBuffers,
                              DWORD dwBufferCount,
                                   LPDWORD lpNumberOfBytesSent,
                              DWORD dwFlags,
                                                      const struct sockaddr     *lpTo,
                              int iTolen,
                                     LPWSAOVERLAPPED lpOverlapped,
                                  LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine,
                                  LPWSATHREADID lpThreadId,
                               LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(lpTo);
    UNREFERENCED_PARAMETER(iTolen);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    return VIOSockSend(s,
                       lpBuffers,
                       dwBufferCount,
                       lpNumberOfBytesSent,
                       dwFlags,
                       lpOverlapped,
                       lpCompletionRoutine,
                       lpThreadId,
                       lpErrno);
}

int        VIOSockSetSockOpt(     SOCKET s,
                                  int level,
                                  int optname,
                                                      const char     *optval,
                                  int optlen,
                                   LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;
    VIRTIO_VSOCK_OPT Opt = {0};

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!optlen)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid optlen\n");
        return WSP_ERROR(WSAEFAULT);
    }

    if (!optval)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Invalid optval\n");
        return WSP_ERROR(WSAEFAULT);
    }

    Opt.level = level;
    Opt.optname = optname;
    Opt.optval = (ULONGLONG)optval;
    Opt.optlen = optlen;

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_SET_SOCK_OPT, &Opt, sizeof(Opt), NULL, 0, NULL, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

int        VIOSockShutdown(     SOCKET s,      int how,       LPINT lpErrno)
{
    int iRes = ERROR_SUCCESS;

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s, socket: %p\n", __FUNCTION__, (PVOID)s);

    if (!VIOSockDeviceControl(s, IOCTL_SOCKET_SHUTDOWN, &how, (DWORD)sizeof(how), NULL, 0, NULL, lpErrno))
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockDeviceControl failed: %d\n", *lpErrno);
        iRes = SOCKET_ERROR;
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return iRes;
}

                      SOCKET        VIOSockSocket(     int af,
                                                       int type,
                                                       int protocol,
                                                           LPWSAPROTOCOL_INFOW lpProtocolInfo,
                                                       GROUP g,
                                                       DWORD dwFlags,
                                                        LPINT lpErrno)
{
    SOCKET s;
    HANDLE hFile;
    VIRTIO_VSOCK_PARAMS SocketParams = {0};

    UNREFERENCED_PARAMETER(lpProtocolInfo);
    UNREFERENCED_PARAMETER(g);
    UNREFERENCED_PARAMETER(dwFlags);

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    if (af != AF_VSOCK)
    {
        TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "Invalid AF!\n");
        *lpErrno = WSAEAFNOSUPPORT;
        return INVALID_SOCKET;
    }

    if (protocol != 0)
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Unsupported protocol\n");
        *lpErrno = WSAEPROTONOSUPPORT;
        return INVALID_SOCKET;
    }

    if (type == SOCK_STREAM)
    {
        SocketParams.Type = VIRTIO_VSOCK_TYPE_STREAM;
    }
    else
    {
        TraceEvents(TRACE_LEVEL_INFORMATION, DBG_SOCKET, "Unsupported socket type\n");
        *lpErrno = WSAESOCKTNOSUPPORT;
        return INVALID_SOCKET;
    }

    hFile = VIOSockCreateFile(&SocketParams, lpErrno);
    if (INVALID_HANDLE_VALUE == hFile)
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "VIOSockCreateFile failed: %u\n", *lpErrno);
        return INVALID_SOCKET;
    }

    s = g_UpcallTable.lpWPUModifyIFSHandle(g_ProtocolInfo.dwCatalogEntryId, (SOCKET)hFile, lpErrno);
    if (INVALID_SOCKET == s)
    {
        TraceEvents(TRACE_LEVEL_ERROR, DBG_SOCKET, "g_UpcallTable.lpWPUModifyIFSHandle failed: %u\n", *lpErrno);
        CloseHandle(hFile);
    }

    TraceEvents(TRACE_LEVEL_VERBOSE, DBG_SOCKET, "<-- %s\n", __FUNCTION__);
    return s;
}

int        VIOSockStringToAddress(     LPWSTR AddressString,
                                       INT AddressFamily,
                                           LPWSAPROTOCOL_INFOW lpProtocolInfo,
                                                                                            LPSOCKADDR lpAddress,
                                          LPINT lpAddressLength,
                                        LPINT lpErrno)
{
    UNREFERENCED_PARAMETER(AddressString);
    UNREFERENCED_PARAMETER(AddressFamily);
    UNREFERENCED_PARAMETER(lpProtocolInfo);
    UNREFERENCED_PARAMETER(lpAddress);
    UNREFERENCED_PARAMETER(lpAddressLength);

    TraceEvents(TRACE_LEVEL_WARNING, DBG_SOCKET, "--> %s\n", __FUNCTION__);

    return WSP_ERROR(WSAEOPNOTSUPP);
}
