/*
 * File Name: main.rs
 * Author: crypto-lab
 */

use p256::{
    ecdh::EphemeralSecret,
    EncodedPoint,
    PublicKey,
};
use rand_core::OsRng; // 安全随机数生成器

fn to_hex(bytes: &[u8], limit: usize) -> String {
    let mut s = String::new();
    let len = bytes.len().min(limit);
    for b in &bytes[..len] {
        s.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > limit {
        s.push_str("...");
    }
    s
}

fn main() {
    println!("-------- \t示例用户 --------");
    println!("-------- ECDH 椭圆曲线密钥交换 Demo --------");

    // 1. 选择曲线 prime256v1
    println!("[1] 使用曲线 prime256v1 (secp256r1)");

    // 2. Alice 生成密钥对
    println!("[2] Alice 生成密钥对");
    let alice_secret = EphemeralSecret::random(&mut OsRng);
    let alice_public = EncodedPoint::from(alice_secret.public_key());

    // 3. Bob 生成密钥对
    println!("[3] Bob 生成密钥对");
    let bob_secret = EphemeralSecret::random(&mut OsRng);
    let bob_public = EncodedPoint::from(bob_secret.public_key());

    // 4. 双方计算共享密钥
    println!("[4] 双方计算共享密钥");

    let bob_pubkey = PublicKey::from_sec1_bytes(bob_public.as_bytes()).unwrap();
    let alice_pubkey = PublicKey::from_sec1_bytes(alice_public.as_bytes()).unwrap();

    let shared_a = alice_secret.diffie_hellman(&bob_pubkey);
    let shared_b = bob_secret.diffie_hellman(&alice_pubkey);

    let key_a = shared_a.raw_secret_bytes();
    let key_b = shared_b.raw_secret_bytes();

    // 5. 验证共享密钥是否一致
    let same = key_a == key_b;
    println!(
        "[5] 验证结果: {}",
        if same {
            "Successfully exchange key."
        } else {
            "Failed."
        }
    );

    // 6. 打印参数与公钥信息
    println!("[6] 参数与公钥信息:");
    println!("曲线名称: prime256v1");

    let ax = &alice_public.as_bytes()[1..33]; // X 坐标
    let bx = &bob_public.as_bytes()[1..33];   // X 坐标

    println!("Alice\t公钥 X: {}", to_hex(ax, 40));
    println!("Bob\t公钥 X: {}", to_hex(bx, 40));
    println!("共享密钥 (前16字节): {}", to_hex(&key_a, 16));
}
