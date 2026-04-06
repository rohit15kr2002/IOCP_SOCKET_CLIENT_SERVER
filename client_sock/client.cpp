#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <iostream>
#include <fstream>
#include <string>
#include <unordered_map>

static const uint8_t XOR_KEY = 0xAB;

std::string xorCrypt(const std::string &data)
{
    std::string out = data;
    for (char &c : out)
        c ^= XOR_KEY;
    return out;
}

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

int main()
{
    auto cfg = readIni("clientConfig.ini");

    std::string serverIP = cfg.count("IP") ? cfg["IP"] : "127.0.0.1";
    int port = cfg.count("Port") ? std::stoi(cfg["Port"]) : 9000;

    std::cout << "[CLIENT] Config -> IP=" << serverIP << "  Port=" << port << "\n";

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET)
    {
        std::cerr << "socket() failed\n";
        return 1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = inet_addr(serverIP.c_str());

    if (connect(sock, (sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR)
    {
        std::cerr << "connect() failed: " << WSAGetLastError() << "\n";
        return 1;
    }
    std::cout << "[CLIENT] Connected to " << serverIP << ":" << port << "\n";

    while (true)
    {
        std::string query;
        std::cout << "\nEnter query (or 'quit' to exit): ";
        std::cin >> query;
        if (query == "quit")
            break;

        std::string cipher = xorCrypt(query);
        if (send(sock, cipher.data(), (int)cipher.size(), 0) == SOCKET_ERROR)
        {
            std::cerr << "[CLIENT] send() failed\n";
            break;
        }
        std::cout << "[CLIENT] Sent: \"" << query << "\"\n";
        std::cout << "[CLIENT] Response:\n";

        char buf[4096];
        bool done = false;
        while (!done)
        {
            int bytes = recv(sock, buf, sizeof(buf) - 1, 0);
            if (bytes <= 0)
            {
                std::cout << "[CLIENT] Connection closed by server.\n";
                done = true;
                break;
            }
            buf[bytes] = '\0';
            std::string plain = xorCrypt(std::string(buf, bytes));
            std::cout << plain;

            if (plain.find("EMPTY") != std::string::npos ||
                plain.find("END") != std::string::npos)
            {
                done = true;
            }
        }
    }

    closesocket(sock);
    WSACleanup();
    return 0;
}
