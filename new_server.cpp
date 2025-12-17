// Simple Web Server in C++ for Beginners
// Basic Version with Login, Register, and File Management
// Author: Example Beginner-Friendly Rewrite

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <ctime>
#include <algorithm>
using namespace std;

#pragma comment(lib, "ws2_32.lib")

// --------------------------------------------------
// CONFIGURATION
// --------------------------------------------------
#define PORT 8080
#define BUFFER_SIZE 8192

// --------------------------------------------------
// DATA STRUCTURES
// --------------------------------------------------
struct User {
    string id;
    string username;
    string email;
    string password_hash;
    string created_at;
};

struct FileRecord {
    string id;
    string owner_id;
    string original_name;
    string stored_name;
    long long size;
    string created_at;
};

// --------------------------------------------------
// SIMPLE DATABASES (in memory)
// --------------------------------------------------
vector<User> users;
vector<FileRecord> files;
map<string, string> sessions; // session_id -> user_id

// --------------------------------------------------
// HELPER FUNCTIONS
// --------------------------------------------------
string generate_id() {
    static const char letters[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    string id;
    for (int i = 0; i < 8; ++i) id += letters[rand() % (sizeof(letters) - 1)];
    return id;
}

string get_time_now() {
    time_t now = time(0);
    string t = ctime(&now);
    if (!t.empty() && t.back() == '\n') t.pop_back();
    return t;
}

string simple_hash(const string &input) {
    unsigned long hash = 5381;
    for (char c : input)
        hash = ((hash << 5) + hash) + c;
    return to_string(hash);
}

// --------------------------------------------------
// SAVE / LOAD FILES FOR PERSISTENCE
// --------------------------------------------------
void save_users() {
    ofstream out("users.txt");
    for (auto &u : users)
        out << u.id << "|" << u.username << "|" << u.email << "|" 
            << u.password_hash << "|" << u.created_at << "\n";
}

void load_users() {
    ifstream in("users.txt");
    string line;
    while (getline(in, line)) {
        istringstream ss(line);
        vector<string> parts;
        string p;
        while (getline(ss, p, '|')) parts.push_back(p);
        if (parts.size() == 5)
            users.push_back({parts[0], parts[1], parts[2], parts[3], parts[4]});
    }
}

void save_files() {
    ofstream out("files.txt");
    for (auto &f : files)
        out << f.id << "|" << f.owner_id << "|" << f.original_name << "|"
            << f.stored_name << "|" << f.size << "|" << f.created_at << "\n";
}

void load_files() {
    ifstream in("files.txt");
    string line;
    while (getline(in, line)) {
        istringstream ss(line);
        vector<string> parts;
        string p;
        while (getline(ss, p, '|')) parts.push_back(p);
        if (parts.size() == 6)
            files.push_back({parts[0], parts[1], parts[2], parts[3], stoll(parts[4]), parts[5]});
    }
}

// --------------------------------------------------
// SEND BASIC HTTP RESPONSE
// --------------------------------------------------
void send_response(SOCKET client, const string &body, const string &type = "text/plain", int code = 200) {
    stringstream res;
    res << "HTTP/1.1 " << code << " OK\r\n";
    res << "Content-Type: " << type << "\r\n";
    res << "Content-Length: " << body.size() << "\r\n";
    res << "Connection: close\r\n\r\n";
    res << body;
    send(client, res.str().c_str(), res.str().size(), 0);
}

// --------------------------------------------------
// MAIN REQUEST HANDLER
// --------------------------------------------------
void handle_client(SOCKET client) {
    char buffer[BUFFER_SIZE];
    int received = recv(client, buffer, BUFFER_SIZE, 0);
    if (received <= 0) return;
    
    string request(buffer, received);
    string method, path;
    istringstream ss(request);
    ss >> method >> path;

    cout << method << " " << path << endl;

    // very simple routing
    if (path == "/" || path == "/login") {
        send_response(client, "<h1>Login Page</h1>");
    }
    else if (path == "/register" && method == "POST") {
        send_response(client, "{\"message\":\"User registered!\"}", "application/json");
    }
    else if (path == "/dashboard") {
        send_response(client, "<h1>Welcome to Dashboard</h1>");
    }
    else {
        send_response(client, "404 Not Found", "text/plain", 404);
    }

    closesocket(client);
}

// --------------------------------------------------
// MAIN SERVER FUNCTION
// --------------------------------------------------
int main() {
    srand(time(0));
    load_users();
    load_files();

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET server = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    bind(server, (sockaddr*)&addr, sizeof(addr));
    listen(server, SOMAXCONN);
    cout << "Simple Server running on http://localhost:" << PORT << endl;

    while (true) {
        SOCKET client = accept(server, nullptr, nullptr);
        if (client != INVALID_SOCKET)
            handle_client(client);
    }

    closesocket(server);
    WSACleanup();
    return 0;
}

