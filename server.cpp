#include <algorithm>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>
#include <winsock2.h>
#include <ws2tcpip.h>


// Link with -lws2_32

#define PORT 8080
#define BUFFER_SIZE 81920

// --- Data Structures ---

struct User {
  std::string id;
  std::string username;
  std::string email;
  std::string password_hash; // Simple hash
  std::string created_at;
};

struct FileRecord {
  std::string id;
  std::string owner_id; // [NEW]
  std::string original_name;
  std::string stored_name;
  long long size;
  std::string mime_type;
  std::string created_at;
};

std::vector<User> users;
std::vector<FileRecord> db;
std::map<std::string, std::string> sessions; // SessionID -> UserID

// --- Helpers ---

std::string generate_uuid() {
  static const char alphanum[] =
      "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  std::string s;
  for (int i = 0; i < 32; ++i)
    s += alphanum[rand() % (sizeof(alphanum) - 1)];
  return s;
}

std::string get_current_time() {
  time_t now = time(0);
  char *dt = ctime(&now);
  std::string s(dt);
  if (!s.empty() && s[s.length() - 1] == '\n')
    s.erase(s.length() - 1);
  return s;
}

// Simple Hash (DJB2-like) for demonstration security
std::string simple_hash(const std::string &str) {
  unsigned long hash = 5381;
  for (char c : str)
    hash = ((hash << 5) + hash) + c; /* hash * 33 + c */
  return std::to_string(hash);
}

// --- Persistence ---

void save_users() {
  std::ofstream out("users.txt");
  for (const auto &u : users) {
    out << u.id << "|" << u.username << "|" << u.email << "|" << u.password_hash
        << "|" << u.created_at << "\n";
  }
}

void load_users() {
  std::ifstream in("users.txt");
  std::string line;
  users.clear();
  while (std::getline(in, line)) {
    if (line.empty())
      continue;
    std::istringstream iss(line);
    std::vector<std::string> parts;
    std::string segment;
    while (std::getline(iss, segment, '|'))
      parts.push_back(segment);
    if (parts.size() >= 5) {
      User u;
      u.id = parts[0];
      u.username = parts[1];
      u.email = parts[2];
      u.password_hash = parts[3];
      u.created_at = parts[4];
      users.push_back(u);
    }
  }
}

void save_db() {
  std::ofstream out("db.txt");
  for (const auto &f : db) {
    out << f.id << "|" << f.owner_id << "|" << f.original_name << "|"
        << f.stored_name << "|" << f.size << "|" << f.mime_type << "|"
        << f.created_at << "\n";
  }
}

void load_db() {
  std::ifstream in("db.txt");
  std::string line;
  db.clear();
  while (std::getline(in, line)) {
    if (line.empty())
      continue;
    std::istringstream iss(line);
    std::vector<std::string> parts;
    std::string segment;
    while (std::getline(iss, segment, '|'))
      parts.push_back(segment);

    // Handle migration (old db might have fewer cols)
    if (parts.size() >= 7) {
      FileRecord r;
      r.id = parts[0];
      r.owner_id = parts[1];
      r.original_name = parts[2];
      r.stored_name = parts[3];
      r.size = std::stoll(parts[4]);
      r.mime_type = parts[5];
      r.created_at = parts[6];
      db.push_back(r);
    }
  }
}

std::string get_content_type(const std::string &path) {
  if (path.find(".html") != std::string::npos)
    return "text/html";
  if (path.find(".css") != std::string::npos)
    return "text/css";
  if (path.find(".js") != std::string::npos)
    return "application/javascript";
  return "text/plain";
}

void send_response(SOCKET client_socket, int status_code,
                   const std::string &status_message,
                   const std::string &content_type, const std::string &body,
                   const std::string &extra_headers = "") {
  std::ostringstream response;
  response << "HTTP/1.1 " << status_code << " " << status_message << "\r\n";
  response << "Content-Type: " << content_type << "\r\n";
  response << "Content-Length: " << body.size() << "\r\n";
  response << "Access-Control-Allow-Origin: *\r\n";
  response << "Connection: close\r\n";
  if (!extra_headers.empty())
    response << extra_headers << "\r\n";
  response << "\r\n";
  response << body;

  send(client_socket, response.str().c_str(), response.str().size(), 0);
}

// --- Auth Parsing ---

std::map<std::string, std::string> parse_cookies(const std::string &header) {
  std::map<std::string, std::string> cookies;
  size_t pos = header.find("Cookie: ");
  if (pos == std::string::npos)
    return cookies;

  std::string s = header.substr(pos + 8);
  s = s.substr(0, s.find("\r\n"));

  std::istringstream iss(s);
  std::string token;
  while (std::getline(iss, token, ';')) {
    size_t eq = token.find('=');
    if (eq != std::string::npos) {
      std::string key = token.substr(0, eq);
      std::string val = token.substr(eq + 1);
      // trim
      key.erase(0, key.find_first_not_of(" "));
      cookies[key] = val;
    }
  }
  return cookies;
}

std::string get_user_from_session(const std::string &header) {
  auto cookies = parse_cookies(header);
  if (cookies.count("session_id")) {
    std::string sid = cookies["session_id"];
    if (sessions.count(sid))
      return sessions[sid];
  }
  return "";
}

// Simple JSON parser for login/register body {"key": "val"}
std::map<std::string, std::string> parse_json_body(const std::string &body) {
  std::map<std::string, std::string> res;
  // VERY Basic parsing, assumes no nested objects and simple string values
  std::string s = body;
  s.erase(remove(s.begin(), s.end(), '{'), s.end());
  s.erase(remove(s.begin(), s.end(), '}'), s.end());
  s.erase(remove(s.begin(), s.end(), '"'), s.end());

  std::istringstream iss(s);
  std::string pair;
  while (std::getline(iss, pair, ',')) {
    size_t colon = pair.find(':');
    if (colon != std::string::npos) {
      std::string key = pair.substr(0, colon);
      std::string val = pair.substr(colon + 1);
      // trim
      key.erase(0, key.find_first_not_of(" \t\n\r"));
      val.erase(0, val.find_first_not_of(" \t\n\r"));
      key.erase(key.find_last_not_of(" \t\n\r") + 1);
      val.erase(val.find_last_not_of(" \t\n\r") + 1);
      res[key] = val;
    }
  }
  return res;
}

// --- Main Handler ---

void handle_client(SOCKET client_socket) {
  std::vector<char> buffer(BUFFER_SIZE);
  int bytes_received = recv(client_socket, buffer.data(), BUFFER_SIZE, 0);
  if (bytes_received <= 0)
    return;

  std::string request_header(buffer.data(), bytes_received);

  std::istringstream iss(request_header);
  std::string method, full_path;
  iss >> method >> full_path;

  std::string path = full_path;
  if (path.find("?") != std::string::npos)
    path = path.substr(0, path.find("?"));

  std::cout << method << " " << path << std::endl;

  // --- BODY EXTRACTION (Simple) ---
  std::string body = "";
  size_t body_pos = request_header.find("\r\n\r\n");
  if (body_pos != std::string::npos) {
    body = request_header.substr(body_pos + 4);
    // If content length > received, we might need more validation, but for JSON
    // auth it's usually small.
  }

  // --- ENDPOINTS ---

  if (method == "GET" && (path == "/" || path == "/login")) {
    std::ifstream f("public/login.html", std::ios::binary);
    std::stringstream b;
    b << f.rdbuf();
    send_response(client_socket, 200, "OK", "text/html", b.str());
  } else if (method == "POST" && path == "/register") {
    auto data = parse_json_body(body);
    std::string user = data["username"];
    std::string pass = data["password"];
    std::string email = data["email"];

    // Validation
    bool exists = false;
    for (const auto &u : users)
      if (u.username == user || u.email == email)
        exists = true;

    if (exists) {
      send_response(client_socket, 400, "Bad Request", "text/json",
                    "{\"error\": \"User exists\"}");
    } else {
      User u;
      u.id = generate_uuid();
      u.username = user;
      u.email = email;
      u.password_hash = simple_hash(pass);
      u.created_at = get_current_time();
      users.push_back(u);
      save_users();
      send_response(client_socket, 200, "OK", "text/json",
                    "{\"message\": \"Registered\"}");
    }
  } else if (method == "POST" && path == "/login") {
    auto data = parse_json_body(body);
    std::string email = data["email"];
    std::string pass = data["password"];
    std::string hash = simple_hash(pass);

    std::string found_uid = "";
    for (const auto &u : users) {
      if (u.email == email && u.password_hash == hash) {
        found_uid = u.id;
        break;
      }
    }

    if (!found_uid.empty()) {
      std::string sid = generate_uuid();
      sessions[sid] = found_uid;
      send_response(client_socket, 200, "OK", "text/json",
                    "{\"message\": \"Login success\"}",
                    "Set-Cookie: session_id=" + sid + "; Path=/; HttpOnly");
    } else {
      send_response(client_socket, 401, "Unauthorized", "text/json",
                    "{\"error\": \"Invalid credentials\"}");
    }
  } else if (method == "POST" && path == "/logout") {
    // Invalidate session logic could be complex (remove from map),
    // but for now client just deletes cookie.
    // We can check cookie and remove from map.
    auto cookies = parse_cookies(request_header);
    if (cookies.count("session_id"))
      sessions.erase(cookies["session_id"]);
    send_response(client_socket, 200, "OK", "text/plain", "Logged out",
                  "Set-Cookie: session_id=; Path=/; Expires=Thu, 01 Jan 1970 "
                  "00:00:00 GMT");
  }
  // --- PROTECTED ROUTES ---
  else if (path == "/dashboard") {
    std::string uid = get_user_from_session(request_header);
    if (uid.empty()) {
      // Redirect to login
      send_response(client_socket, 302, "Found", "text/html", "Redirecting...",
                    "Location: /login");
    } else {
      std::ifstream f("public/dashboard.html", std::ios::binary);
      std::stringstream b;
      b << f.rdbuf();
      send_response(client_socket, 200, "OK", "text/html", b.str());
    }
  } else if (method == "GET" && path == "/files") {
    std::string uid = get_user_from_session(request_header);
    if (uid.empty()) {
      send_response(client_socket, 401, "Unauthorized", "text/json", "[]");
      closesocket(client_socket);
      return;
    }

    std::string json = "[";
    bool first = true;
    for (const auto &f : db) {
      if (f.owner_id == uid) {
        if (!first)
          json += ",";
        json += "{";
        json += "\"id\":\"" + f.id + "\",";
        json += "\"original_name\":\"" + f.original_name + "\",";
        json += "\"size\":" + std::to_string(f.size);
        json += "}";
        first = false;
      }
    }
    json += "]";
    send_response(client_socket, 200, "OK", "application/json", json);
  } else if (method == "POST" && path == "/files") {
    std::string uid = get_user_from_session(request_header);
    if (uid.empty()) {
      send_response(client_socket, 401, "Unauthorized", "text/plain",
                    "Login required");
      closesocket(client_socket);
      return;
    }

    // ... Multipart Logic Same as before but add owner_id to struct ...
    // (Reusing simplified logic, but need to be careful with buffer reading
    // again)

    // Find Boundary
    std::string content_type_header =
        "Content-Type: multipart/form-data; boundary=";
    size_t ct_pos = request_header.find(content_type_header);
    if (ct_pos == std::string::npos) {
      send_response(client_socket, 400, "Bad Request", "text/plain",
                    "Not multipart");
      closesocket(client_socket);
      return;
    }

    std::string boundary =
        request_header.substr(ct_pos + content_type_header.length());
    boundary = boundary.substr(0, boundary.find("\r\n"));
    std::string boundary_start = "--" + boundary;

    // Find Content-Length
    size_t cl_pos = request_header.find("Content-Length: ");
    int content_length = std::stoi(request_header.substr(cl_pos + 16));

    size_t body_start = request_header.find("\r\n\r\n") + 4;
    std::vector<char> full_body;
    full_body.insert(full_body.end(), buffer.begin() + body_start,
                     buffer.begin() + bytes_received);

    int remaining = content_length - (bytes_received - body_start);
    while (remaining > 0) {
      int r = recv(client_socket, buffer.data(), BUFFER_SIZE, 0);
      if (r <= 0)
        break;
      full_body.insert(full_body.end(), buffer.begin(), buffer.begin() + r);
      remaining -= r;
    }

    std::string body_str(full_body.begin(), full_body.end());
    size_t filename_pos = body_str.find("filename=\"");

    if (filename_pos != std::string::npos) {
      size_t fn_end = body_str.find("\"", filename_pos + 10);
      std::string original_name =
          body_str.substr(filename_pos + 10, fn_end - (filename_pos + 10));

      size_t file_start = body_str.find("\r\n\r\n", filename_pos) + 4;
      size_t file_end = body_str.find(boundary_start, file_start);
      file_end -= 2;

      std::string file_data =
          body_str.substr(file_start, file_end - file_start);

      // SAVE
      std::string uuid = generate_uuid();
      // Encrypt and Save
      char key = 'S';
      for (size_t i = 0; i < file_data.size(); ++i)
        file_data[i] ^= key;
      std::ofstream ofs("uploads/" + uuid, std::ios::binary);
      ofs.write(file_data.c_str(), file_data.size());
      ofs.close();

      // DB Record
      FileRecord rec;
      rec.id =
          std::to_string(time(0)) + generate_uuid().substr(0, 4); // unique ID
      rec.owner_id = uid; // BIND TO USER
      rec.original_name = original_name;
      rec.stored_name = uuid;
      rec.size = file_data.size();
      rec.mime_type = "application/octet-stream";
      rec.created_at = get_current_time();

      db.push_back(rec);
      save_db();

      send_response(client_socket, 200, "OK", "text/plain", "Upload Success");
    } else {
      send_response(client_socket, 400, "Bad Request", "text/plain",
                    "No filename found");
    }
  } else if (path.find("/files/") == 0 &&
             path.find("/download") != std::string::npos) {
    std::string uid = get_user_from_session(request_header);
    if (uid.empty()) {
      send_response(client_socket, 401, "Unauthorized", "text/plain",
                    "Login required");
      closesocket(client_socket);
      return;
    }

    size_t start = 7;
    size_t end = path.find("/download");
    std::string id = path.substr(start, end - start);

    bool found = false;
    for (const auto &f : db) {
      if (f.id == id) {
        if (f.owner_id != uid) {
          send_response(client_socket, 403, "Forbidden", "text/plain",
                        "Access Denied");
          return;
        }

        std::string filepath = "uploads/" + f.stored_name;
        std::ifstream ifs(filepath, std::ios::binary);
        if (ifs) {
          std::string content((std::istreambuf_iterator<char>(ifs)),
                              (std::istreambuf_iterator<char>()));
          char key = 'S';
          for (size_t i = 0; i < content.size(); ++i)
            content[i] ^= key;

          std::ostringstream response;
          response << "HTTP/1.1 200 OK\r\n";
          response << "Content-Type: application/octet-stream\r\n";
          response << "Content-Disposition: attachment; filename=\""
                   << f.original_name << "\"\r\n";
          response << "Content-Length: " << content.size() << "\r\n";
          response << "Connection: close\r\n\r\n";
          response << content;
          send(client_socket, response.str().c_str(), response.str().size(), 0);
          found = true;
        }
        break;
      }
    }
    if (!found)
      send_response(client_socket, 404, "Not Found", "text/plain",
                    "File not found");
  } else {
    // STATIC FILES (Allow public access to style and login scripts, prevent
    // dashboard direct access if not handled above)
    std::string file_path = "./public" + path;
    std::ifstream file(file_path, std::ios::binary);
    if (file) {
      std::stringstream b;
      b << file.rdbuf();
      send_response(client_socket, 200, "OK", get_content_type(file_path),
                    b.str());
    } else {
      send_response(client_socket, 404, "Not Found", "text/plain", "Not Found");
    }
  }

  closesocket(client_socket);
}

int main() {
  srand(time(0));
  load_users();
  load_db();

  WSADATA wsaData;
  if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    return 1;

  SOCKET server_socket = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in server_addr;
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = INADDR_ANY;
  server_addr.sin_port = htons(PORT);

  if (bind(server_socket, (sockaddr *)&server_addr, sizeof(server_addr)) ==
      SOCKET_ERROR)
    return 1;
  if (listen(server_socket, SOMAXCONN) == SOCKET_ERROR)
    return 1;

  std::cout << "Server (Auth Edition) started on http://localhost:" << PORT
            << std::endl;

  while (true) {
    SOCKET client_socket = accept(server_socket, NULL, NULL);
    if (client_socket != INVALID_SOCKET) {
      handle_client(client_socket);
    }
  }

  closesocket(server_socket);
  WSACleanup();
  return 0;
}
