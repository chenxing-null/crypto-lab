/*
 * File Name: Bob.cpp
 * Author: crypto-lab
 * Description: ECDH Key Exchange - Bob (Client)
 */

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <iostream>
#include <vector>
#include <memory>
#include <iomanip>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

using namespace std;

// 自动释放 OpenSSL 对象资源的辅助类
struct ECDeleter
{
    void operator()(EC_KEY *key) const { EC_KEY_free(key); }
};
using EC_ptr = unique_ptr<EC_KEY, ECDeleter>;

#define COLOR_RESET "\033[0m"
#define COLOR_RED "\033[31m"
#define COLOR_GREEN "\033[32m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_BLUE "\033[34m"
#define COLOR_MAGENTA "\033[35m"
#define COLOR_CYAN "\033[36m"

class ECDHBob
{
private:
    EC_ptr ec_key;
    int client_fd;

public:
    ECDHBob() : client_fd(-1)
    {
        OpenSSL_add_all_algorithms();
    }

    ~ECDHBob()
    {
        if (client_fd != -1)
            close(client_fd);
    }

    bool connectToServer(const string &host, int port)
    {
        client_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (client_fd == -1)
        {
            cerr << COLOR_RED << "创建socket失败" << COLOR_RESET << endl;
            return false;
        }

        sockaddr_in server_addr;
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);

        if (inet_pton(AF_INET, host.c_str(), &server_addr.sin_addr) <= 0)
        {
            cerr << COLOR_RED << "无效的服务器地址" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_CYAN << "连接到Alice (" << host << ":" << port << ")..." << COLOR_RESET << endl;

        if (connect(client_fd, (sockaddr *)&server_addr, sizeof(server_addr)) < 0)
        {
            cerr << COLOR_RED << "连接服务器失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "成功连接到Alice" << COLOR_RESET << endl;
        return true;
    }

    bool generateKeyPair()
    {
        cout << COLOR_YELLOW << "生成ECDH密钥对..." << COLOR_RESET << endl;

        ec_key.reset(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
        if (!ec_key)
        {
            cerr << COLOR_RED << "创建椭圆曲线失败" << COLOR_RESET << endl;
            return false;
        }

        if (EC_KEY_generate_key(ec_key.get()) != 1)
        {
            cerr << COLOR_RED << "生成密钥对失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "Bob密钥对生成完成" << COLOR_RESET << endl;
        return true;
    }

    bool receivePublicKey(EC_POINT *&alice_pub_key)
    {
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        uint32_t net_len;
        if (recv(client_fd, &net_len, sizeof(net_len), 0) != sizeof(net_len))
        {
            return false;
        }
        size_t key_len = ntohl(net_len);

        vector<unsigned char> pub_key_data(key_len);
        if (recv(client_fd, pub_key_data.data(), key_len, 0) != (ssize_t)key_len)
        {
            return false;
        }

        alice_pub_key = EC_POINT_new(group);
        if (!alice_pub_key)
            return false;

        if (EC_POINT_oct2point(group, alice_pub_key, pub_key_data.data(), key_len, nullptr) != 1)
        {
            EC_POINT_free(alice_pub_key);
            return false;
        }

        cout << COLOR_GREEN << "已接收Alice公钥" << COLOR_RESET << endl;
        return true;
    }

    bool sendPublicKey()
    {
        const EC_POINT *pub_key = EC_KEY_get0_public_key(ec_key.get());
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        // 获取公钥长度
        size_t key_len = EC_POINT_point2oct(group, pub_key,
                                            POINT_CONVERSION_UNCOMPRESSED,
                                            nullptr, 0, nullptr);
        if (key_len == 0)
            return false;

        // 发送公钥
        vector<unsigned char> pub_key_data(key_len);
        EC_POINT_point2oct(group, pub_key, POINT_CONVERSION_UNCOMPRESSED,
                           pub_key_data.data(), key_len, nullptr);

        // 先发送公钥长度
        uint32_t net_len = htonl(key_len);
        if (send(client_fd, &net_len, sizeof(net_len), 0) != sizeof(net_len))
        {
            return false;
        }

        // 发送公钥数据
        if (send(client_fd, pub_key_data.data(), key_len, 0) != (ssize_t)key_len)
        {
            return false;
        }

        cout << COLOR_GREEN << "已发送Bob公钥给Alice" << COLOR_RESET << endl;
        return true;
    }

    bool computeSharedSecret(const EC_POINT *alice_pub_key, vector<unsigned char> &shared_secret)
    {
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        size_t secret_len = (EC_GROUP_get_degree(group) + 7) / 8;
        shared_secret.resize(secret_len);

        int len = ECDH_compute_key(shared_secret.data(), shared_secret.size(),
                                   alice_pub_key, ec_key.get(), nullptr);
        if (len <= 0)
        {
            return false;
        }

        shared_secret.resize(len);
        return true;
    }

    void printKeyInfo(const vector<unsigned char> &shared_secret)
    {
        const BIGNUM *priv_key = EC_KEY_get0_private_key(ec_key.get());
        const EC_POINT *pub_key = EC_KEY_get0_public_key(ec_key.get());
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        BIGNUM *x = BN_new();
        BIGNUM *y = BN_new();
        EC_POINT_get_affine_coordinates_GFp(group, pub_key, x, y, nullptr);

        char *priv_hex = BN_bn2hex(priv_key);
        char *pub_x_hex = BN_bn2hex(x);

        cout << COLOR_MAGENTA << "ECDH密钥交换结果:" << COLOR_RESET << endl;
        cout << "─────────────────────────────────────────────────────────────────" << endl;
        cout << COLOR_CYAN << "曲线名称:" << COLOR_RESET << " prime256v1 (NID_X9_62_prime256v1)" << endl;
        cout << COLOR_CYAN << "Bob私钥:" << COLOR_RESET << " " << string(priv_hex) << endl;
        cout << COLOR_CYAN << "Bob公钥X:" << COLOR_RESET << " " << string(pub_x_hex) << endl;
        cout << COLOR_CYAN << "共享密钥:" << COLOR_RESET << " ";
        for (size_t i = 0; i < min((size_t)16, shared_secret.size()); i++)
        {
            cout << hex << setw(2) << setfill('0') << (int)shared_secret[i];
        }
        cout << dec << "..." << endl;
        cout << COLOR_CYAN << "密钥长度:" << COLOR_RESET << " " << shared_secret.size() << " 字节" << endl;
        cout << "─────────────────────────────────────────────────────────────────" << endl;

        OPENSSL_free(priv_hex);
        OPENSSL_free(pub_x_hex);
        BN_free(x);
        BN_free(y);
    }

    void run(const string &host, int port)
    {
        cout << COLOR_BLUE << "-------- ECDH密钥交换 - Bob --------" << COLOR_RESET << endl;
        cout << COLOR_BLUE << "---------  示例用户 ---------" << COLOR_RESET << endl;

        if (!connectToServer(host, port))
        {
            return;
        }

        if (!generateKeyPair())
        {
            return;
        }

        // 接收和发送公钥
        EC_POINT *alice_pub_key = nullptr;
        if (!receivePublicKey(alice_pub_key))
        {
            cerr << COLOR_RED << "接收Alice公钥失败" << COLOR_RESET << endl;
            return;
        }

        if (!sendPublicKey())
        {
            cerr << COLOR_RED << "发送公钥失败" << COLOR_RESET << endl;
            EC_POINT_free(alice_pub_key);
            return;
        }

        // 计算共享密钥
        vector<unsigned char> shared_secret;
        if (!computeSharedSecret(alice_pub_key, shared_secret))
        {
            cerr << COLOR_RED << "计算共享密钥失败" << COLOR_RESET << endl;
            EC_POINT_free(alice_pub_key);
            return;
        }

        cout << COLOR_GREEN << "Wow!!! ECDH密钥交换成功完成!" << COLOR_RESET << endl;

        // 打印密钥信息
        printKeyInfo(shared_secret);

        EC_POINT_free(alice_pub_key);

        cout << COLOR_YELLOW << "连接结束" << COLOR_RESET << endl;
    }
};

int main()
{
    ECDHBob bob;
    bob.run("127.0.0.1", 8080); // 连接到本地Alice
    return 0;
}