/*
 * File Name: Alice.cpp
 * Author: crypto-lab
 * Description: ECDH Key Exchange - Alice (Server)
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

// 为方便流程图展示，定义颜色展示的宏
#define COLOR_RESET "\033[0m"
#define COLOR_RED "\033[31m"
#define COLOR_GREEN "\033[32m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_BLUE "\033[34m"
#define COLOR_MAGENTA "\033[35m"
#define COLOR_CYAN "\033[36m"

class ECDHAlice
{
private:
    EC_ptr ec_key;
    int server_fd, client_fd;

public:
    ECDHAlice() : server_fd(-1), client_fd(-1)
    {
        OpenSSL_add_all_algorithms();
    }

    ~ECDHAlice()
    {
        if (client_fd != -1)
            close(client_fd);
        if (server_fd != -1)
            close(server_fd);
    }

    bool initializeServer(int port)
    {
        // 创建socket
        server_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (server_fd == -1)
        {
            cerr << COLOR_RED << "创建socket失败" << COLOR_RESET << endl;
            return false;
        }

        // 设置socket选项
        int opt = 1;
        if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)))
        {
            cerr << COLOR_RED << "设置socket选项失败" << COLOR_RESET << endl;
            return false;
        }

        // 绑定地址
        sockaddr_in address;
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = INADDR_ANY;
        address.sin_port = htons(port);

        if (bind(server_fd, (sockaddr *)&address, sizeof(address)) < 0)
        {
            cerr << COLOR_RED << "绑定端口 " << port << " 失败" << COLOR_RESET << endl;
            return false;
        }

        // 监听连接
        if (listen(server_fd, 3) < 0)
        {
            cerr << COLOR_RED << "监听失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_CYAN << "等待Bob连接在端口 " << port << "..." << COLOR_RESET << endl;

        // 接受连接
        sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        client_fd = accept(server_fd, (sockaddr *)&client_addr, &client_len);
        if (client_fd < 0)
        {
            cerr << COLOR_RED << "接受连接失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "Bob已连接: " << inet_ntoa(client_addr.sin_addr) << COLOR_RESET << endl;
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

        cout << COLOR_GREEN << "Alice密钥对生成完成" << COLOR_RESET << endl;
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

        cout << COLOR_GREEN << "已发送Alice公钥给Bob" << COLOR_RESET << endl;
        return true;
    }

    bool receivePublicKey(EC_POINT *&bob_pub_key)
    {
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        // 接收公钥长度
        uint32_t net_len;
        if (recv(client_fd, &net_len, sizeof(net_len), 0) != sizeof(net_len))
        {
            return false;
        }
        size_t key_len = ntohl(net_len);

        // 接收公钥数据
        vector<unsigned char> pub_key_data(key_len);
        if (recv(client_fd, pub_key_data.data(), key_len, 0) != (ssize_t)key_len)
        {
            return false;
        }

        // 转换公钥数据为EC_POINT
        bob_pub_key = EC_POINT_new(group);
        if (!bob_pub_key)
            return false;

        if (EC_POINT_oct2point(group, bob_pub_key, pub_key_data.data(), key_len, nullptr) != 1)
        {
            EC_POINT_free(bob_pub_key);
            return false;
        }

        cout << COLOR_GREEN << "已接收Bob公钥" << COLOR_RESET << endl;
        return true;
    }

    bool computeSharedSecret(const EC_POINT *bob_pub_key, vector<unsigned char> &shared_secret)
    {
        const EC_GROUP *group = EC_KEY_get0_group(ec_key.get());

        // 计算共享密钥长度
        size_t secret_len = (EC_GROUP_get_degree(group) + 7) / 8;
        shared_secret.resize(secret_len);

        // 计算ECDH共享密钥
        int len = ECDH_compute_key(shared_secret.data(), shared_secret.size(),
                                   bob_pub_key, ec_key.get(), nullptr);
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
        cout << COLOR_CYAN << "Alice私钥:" << COLOR_RESET << " " << string(priv_hex) << endl;
        cout << COLOR_CYAN << "Alice公钥X:" << COLOR_RESET << " " << string(pub_x_hex) << endl;
        cout  << COLOR_CYAN << "共享密钥:" << COLOR_RESET << " ";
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

    void run(int port)
    {
        cout << COLOR_CYAN << "-------- ECDH密钥交换 - Alice --------" << COLOR_RESET << endl;
        cout << COLOR_CYAN << "---------  示例用户 ---------" << COLOR_RESET << endl;

        if (!initializeServer(port))
        {
            return;
        }

        if (!generateKeyPair())
        {
            return;
        }

        // 发送和接收公钥
        if (!sendPublicKey())
        {
            cerr << COLOR_RED << "发送公钥失败" << COLOR_RESET << endl;
            return;
        }

        EC_POINT *bob_pub_key = nullptr;
        if (!receivePublicKey(bob_pub_key))
        {
            cerr << COLOR_RED << "接收Bob公钥失败" << COLOR_RESET << endl;
            return;
        }

        // 计算共享密钥
        vector<unsigned char> shared_secret;
        if (!computeSharedSecret(bob_pub_key, shared_secret))
        {
            cerr << COLOR_RED << "计算共享密钥失败" << COLOR_RESET << endl;
            EC_POINT_free(bob_pub_key);
            return;
        }

        cout << COLOR_GREEN << "Wow!!! ECDH密钥交换成功完成!" << COLOR_RESET << endl;

        // 打印密钥信息
        printKeyInfo(shared_secret);

        EC_POINT_free(bob_pub_key);

        cout << COLOR_YELLOW << "连接结束" << COLOR_RESET << endl;
    }
};

int main()
{
    ECDHAlice alice;
    alice.run(8080); // 使用8080端口
    return 0;
}