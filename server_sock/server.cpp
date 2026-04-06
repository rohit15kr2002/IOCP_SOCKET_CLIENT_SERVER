#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mswsock.h>

#include <iostream>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>
#include <ctime>
#include <atomic>

static const uint8_t XOR_KEY = 0xAB;

std::string xorCrypt(const std::string &data)
{
    std::string out = data;
    for (char &c : out)
        c ^= XOR_KEY;
    return out;
}

using SubMap = std::unordered_map<std::string, int>;
static const std::unordered_map<std::string, SubMap> COLLECTION = {
    {"SetA", {{"One", 1}, {"Two", 2}}},
    {"SetB", {{"Three", 3}, {"Four", 4}}},
    {"SetC", {{"Five", 5}, {"Six", 6}}},
    {"SetD", {{"Seven", 7}, {"Eight", 8}}},
    {"SetE", {{"Nine", 9}, {"Ten", 10}}}};

enum class OpType
{
    RECV,
    SEND
};

constexpr int BUFFER_SIZE = 4096;

struct PerIoData
{
    OVERLAPPED overlapped{};
    WSABUF wsaBuf{};
    char buffer[BUFFER_SIZE]{};
    OpType opType{};
};

struct PerClientData
{
    SOCKET socket = INVALID_SOCKET;
};

static HANDLE g_iocp = nullptr;
static std::atomic<bool> g_running{true};

std::unordered_map<std::string, std::string> readIni(const std::string &path)
{
    std::unordered_map<std::string, std::string> cfg;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line))
    {
        if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[')
            continue;
        auto eq = line.find('=');
        if (eq == std::string::npos)
            continue;
        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        while (!key.empty() && key.back() == ' ')
            key.pop_back();
        while (!val.empty() && val.front() == ' ')
            val = val.substr(1);
        while (!val.empty() && (val.back() == '\r' || val.back() == '\n' || val.back() == ' '))
            val.pop_back();
        cfg[key] = val;
    }
    return cfg;
}

std::string currentTimestamp()
{
    time_t now = time(nullptr);
    struct tm t;
    localtime_s(&t, &now);
    char buf[32];
    strftime(buf, sizeof(buf), "%d-%m-%Y %H:%M:%S", &t);
    return buf;
}

std::pair<std::string, std::string> parseQuery(const std::string &query)
{
    auto pos = query.find('-');
    if (pos == std::string::npos)
        return {"", ""};
    return {query.substr(0, pos), query.substr(pos + 1)};
}

bool postRecv(PerClientData *cd)
{
    auto *io = new PerIoData();
    io->opType = OpType::RECV;
    io->wsaBuf.buf = io->buffer;
    io->wsaBuf.len = BUFFER_SIZE - 1;

    DWORD flags = 0, bytes = 0;
    int rc = WSARecv(cd->socket, &io->wsaBuf, 1, &bytes, &flags, &io->overlapped, nullptr);
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING)
    {
        delete io;
        return false;
    }
    return true;
}

bool postSend(PerClientData *cd, const std::string &plaintext)
{
    std::string cipher = xorCrypt(plaintext);
    auto *io = new PerIoData();
    io->opType = OpType::SEND;
    memcpy(io->buffer, cipher.data(), cipher.size());
    io->wsaBuf.buf = io->buffer;
    io->wsaBuf.len = (ULONG)cipher.size();

    DWORD bytes = 0;
    int rc = WSASend(cd->socket, &io->wsaBuf, 1, &bytes, 0, &io->overlapped, nullptr);
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING)
    {
        delete io;
        return false;
    }
    return true;
}

struct TimerArgs
{
    PerClientData *cd;
    int n;
};

DWORD WINAPI timerSendThread(LPVOID param)
{
    auto *args = reinterpret_cast<TimerArgs *>(param);
    PerClientData *cd = args->cd;
    int n = args->n;
    delete args;

    for (int i = 0; i < n; ++i)
    {
        std::string ts = currentTimestamp() + "\n";
        std::cout << "[SERVER] Sending time #" << (i + 1) << " : " << ts;
        postSend(cd, ts);
        if (i < n - 1)
            Sleep(1000);
    }
    postSend(cd, "END\n");
    return 0;
}

void processQuery(PerClientData *cd, const std::string &query)
{
    std::cout << "[SERVER] Query: \"" << query << "\"\n";

    auto [setKey, subKey] = parseQuery(query);

    auto setIt = COLLECTION.find(setKey);
    if (setIt == COLLECTION.end())
    {
        postSend(cd, "EMPTY\n");
        return;
    }
    auto subIt = setIt->second.find(subKey);
    if (subIt == setIt->second.end())
    {
        postSend(cd, "EMPTY\n");
        return;
    }

    int n = subIt->second;
    std::cout << "[SERVER] n=" << n << "\n";

    auto *args = new TimerArgs{cd, n};
    HANDLE h = CreateThread(nullptr, 0, timerSendThread, args, 0, nullptr);
    if (h)
        CloseHandle(h);
}

DWORD WINAPI workerThread(LPVOID)
{
    while (g_running)
    {
        DWORD bytesTransferred = 0;
        ULONG_PTR completionKey = 0;
        OVERLAPPED *pOv = nullptr;

        BOOL ok = GetQueuedCompletionStatus(g_iocp, &bytesTransferred,
                                            &completionKey, &pOv, INFINITE);

        if (completionKey == 0 && pOv == nullptr)
            break;

        auto *cd = reinterpret_cast<PerClientData *>(completionKey);
        auto *io = CONTAINING_RECORD(pOv, PerIoData, overlapped);

        if (!ok || bytesTransferred == 0)
        {
            if (cd)
            {
                std::cout << "[SERVER] Client disconnected (socket=" << cd->socket << ")\n";
                closesocket(cd->socket);
                delete cd;
            }
            delete io;
            continue;
        }

        switch (io->opType)
        {
        case OpType::RECV:
        {
            io->buffer[bytesTransferred] = '\0';
            std::string plain = xorCrypt(std::string(io->buffer, bytesTransferred));
            while (!plain.empty() &&
                   (plain.back() == '\n' || plain.back() == '\r' || plain.back() == ' '))
                plain.pop_back();

            processQuery(cd, plain);

            delete io;
            if (!postRecv(cd))
            {
                closesocket(cd->socket);
                delete cd;
            }
            break;
        }
        case OpType::SEND:
            delete io;
            break;

        default:
            delete io;
            break;
        }
    }
    return 0;
}

int main()
{
    auto cfg = readIni("serverConfig.ini");

    std::string host = cfg.count("IP") ? cfg["IP"] : "127.0.0.1";
    int port = cfg.count("Port") ? std::stoi(cfg["Port"]) : 9000;
    int workerCount = cfg.count("WorkerThreads") ? std::stoi(cfg["WorkerThreads"]) : 4;

    std::cout << "[SERVER] Config -> IP=" << host
              << "  Port=" << port
              << "  Workers=" << workerCount << "\n";

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, workerCount);
    if (!g_iocp)
    {
        std::cerr << "CreateIoCompletionPort failed: " << GetLastError() << "\n";
        return 1;
    }

    SOCKET listenSock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                   nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (listenSock == INVALID_SOCKET)
    {
        std::cerr << "WSASocket failed\n";
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = inet_addr(host.c_str());

    if (bind(listenSock, (sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR)
    {
        std::cerr << "bind failed: " << WSAGetLastError() << "\n";
        return 1;
    }
    if (listen(listenSock, SOMAXCONN) == SOCKET_ERROR)
    {
        std::cerr << "listen failed\n";
        return 1;
    }
    std::cout << "[SERVER] Listening...\n";

    std::vector<HANDLE> workers(workerCount);
    for (int i = 0; i < workerCount; ++i)
        workers[i] = CreateThread(nullptr, 0, workerThread, nullptr, 0, nullptr);

    while (g_running)
    {
        sockaddr_in clientAddr{};
        int addrLen = sizeof(clientAddr);

        SOCKET clientSock = WSAAccept(listenSock, (sockaddr *)&clientAddr, &addrLen, nullptr, 0);
        if (clientSock == INVALID_SOCKET)
        {
            if (!g_running)
                break;
            std::cerr << "WSAAccept failed: " << WSAGetLastError() << "\n";
            continue;
        }

        std::cout << "[SERVER] New client: "
                  << inet_ntoa(clientAddr.sin_addr) << ":"
                  << ntohs(clientAddr.sin_port) << "\n";

        auto *cd = new PerClientData();
        cd->socket = clientSock;

        CreateIoCompletionPort((HANDLE)clientSock, g_iocp, (ULONG_PTR)cd, 0);

        if (!postRecv(cd))
        {
            std::cerr << "postRecv failed\n";
            closesocket(clientSock);
            delete cd;
        }
    }

    g_running = false;
    closesocket(listenSock);
    for (int i = 0; i < workerCount; ++i)
        PostQueuedCompletionStatus(g_iocp, 0, 0, nullptr);
    WaitForMultipleObjects(workerCount, workers.data(), TRUE, 3000);
    for (auto h : workers)
        CloseHandle(h);
    CloseHandle(g_iocp);
    WSACleanup();
    return 0;
}
