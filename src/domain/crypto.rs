//! 编程助手使用的密码学与编码算法。
//!
//! 具体密码学原语全部使用 RustCrypto crate，本模块只保留应用层接口和
//! 所需的分组模式/PKCS#7 填充组合。

#[cfg(test)]
use aes::cipher::BlockCipherDecrypt;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use des::{Des, TdesEde3};
use rc4::{Rc4, StreamCipher};
use sha3::{Digest, Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use std::iter::repeat_n;

pub fn sha3_224(data: &[u8]) -> Vec<u8> {
    Sha3_224::digest(data).to_vec()
}

pub fn sha3_256(data: &[u8]) -> Vec<u8> {
    Sha3_256::digest(data).to_vec()
}

pub fn sha3_384(data: &[u8]) -> Vec<u8> {
    Sha3_384::digest(data).to_vec()
}

pub fn sha3_512(data: &[u8]) -> Vec<u8> {
    Sha3_512::digest(data).to_vec()
}

pub fn aes_encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    let mut b = aes::Block::from(*block);
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).expect("valid AES-128 key length");
            cipher.encrypt_block(&mut b);
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).expect("valid AES-192 key length");
            cipher.encrypt_block(&mut b);
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).expect("valid AES-256 key length");
            cipher.encrypt_block(&mut b);
        }
        length => panic!("invalid AES key length: {length}"),
    }
    *block = b.into();
}

fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let padding = block_size - data.len() % block_size;
    let mut output = data.to_vec();
    output.extend(repeat_n(padding as u8, padding));
    output
}

pub fn aes_encrypt_ecb(key: &[u8], data: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(data, 16);
    let mut output = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        aes_encrypt_block(key, &mut block);
        output.extend_from_slice(&block);
    }
    output
}

fn des_encrypt_block(key: &[u8; 8], block: &mut [u8; 8]) {
    let cipher = Des::new_from_slice(key).expect("valid DES key length");
    let mut b = des::cipher::Block::<Des>::from(*block);
    cipher.encrypt_block(&mut b);
    *block = b.into();
}

#[cfg(test)]
fn des_decrypt_block(key: &[u8; 8], block: &mut [u8; 8]) {
    let cipher = Des::new_from_slice(key).expect("valid DES key length");
    let mut b = des::cipher::Block::<Des>::from(*block);
    cipher.decrypt_block(&mut b);
    *block = b.into();
}

pub fn des_encrypt_ecb(key: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(data, 8);
    let mut output = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        des_encrypt_block(key, &mut block);
        output.extend_from_slice(&block);
    }
    output
}

fn triple_des_encrypt_block(key: &[u8; 24], block: &mut [u8; 8]) {
    let cipher = TdesEde3::new_from_slice(key).expect("valid 3DES key length");
    let mut b = des::cipher::Block::<TdesEde3>::from(*block);
    cipher.encrypt_block(&mut b);
    *block = b.into();
}

pub fn triple_des_encrypt_ecb(key: &[u8; 24], data: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(data, 8);
    let mut output = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        triple_des_encrypt_block(key, &mut block);
        output.extend_from_slice(&block);
    }
    output
}

pub fn rc4(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let key = &key[..key.len().min(256)];
    let mut cipher = Rc4::new_from_slice(key).expect("RC4 key length must be 1..=256 bytes");
    let mut output = data.to_vec();
    cipher.apply_keystream(&mut output);
    output
}

pub fn xor_bytes(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(index, byte)| byte ^ key[index % key.len()])
        .collect()
}

/// 按目标长度循环或截断用户提供的密钥。
pub fn fit_key(key: &[u8], length: usize) -> Vec<u8> {
    (0..length).map(|index| key[index % key.len()]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha3_matches_standard_vectors() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(sha3_224(b"").len(), 28);
        assert_eq!(sha3_384(b"").len(), 48);
    }

    #[test]
    fn aes_matches_standard_vector() {
        let key: Vec<u8> = (0..16).collect();
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        aes_encrypt_block(&key, &mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
    }

    #[test]
    fn des_and_triple_des_match_standard_vectors() {
        let key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let mut block = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        des_encrypt_block(&key, &mut block);
        assert_eq!(hex(&block), "85e813540f0ab405");

        let triple_key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
            0xef, 0x01, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23,
        ];
        let encrypted = triple_des_encrypt_ecb(&triple_key, b"12345678");
        let mut block = [0u8; 8];
        block.copy_from_slice(&encrypted[..8]);
        let mut k1 = [0u8; 8];
        let mut k2 = [0u8; 8];
        let mut k3 = [0u8; 8];
        k1.copy_from_slice(&triple_key[..8]);
        k2.copy_from_slice(&triple_key[8..16]);
        k3.copy_from_slice(&triple_key[16..24]);
        des_decrypt_block(&k3, &mut block);
        des_encrypt_block(&k2, &mut block);
        des_decrypt_block(&k1, &mut block);
        assert_eq!(&block, b"12345678");
    }

    #[test]
    fn rc4_and_xor_roundtrip() {
        assert_eq!(hex(&rc4(b"Plaintext", b"Key")), "bbf316e8d940af0ad3");
        let encrypted = xor_bytes(b"hello", b"k");
        assert_eq!(xor_bytes(&encrypted, b"k"), b"hello");
    }
}
