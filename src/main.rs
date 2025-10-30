[dependencies]
rsa = { version = "0.9", features = ["sha2"] } # Crate RSA, com suporte a SHA-2 para o preenchimento (padding) OAEP
rand = "0.8" # Gerador de números aleatórios
base64 = "0.21" # Para converter o texto cifrado binário em uma string legível (Base64)   

use rsa::{
    pkcs1v15::{Pkcs1v15Encrypt, Pkcs1v15Sign}, // Usado no exemplo da documentação
    Oaep
    RsaPrivateKey, 
    RsaPublicKey,
    pkcs8::{EncodePublicKey, EncodePrivateKey}, // Para exportar chaves (opcional, mas útil)
    rand_core::OsRng, // Gerador de números aleatórios do sistema operacional
    signature::{
        Signer, Verifier,
    }, // Traits para Assinatura (não é estritamente RSA, mas é uma aplicação comum)
};
use sha2::Sha256;
use base64; // Para codificar/decodificar o texto cifrado em uma string

// Define o tamanho da chave em bits. 2048 é o padrão de mercado atual.
const KEY_SIZE_BITS: usize = 2048; 

// Estrutura para armazenar as chaves (opcional, mas organiza o código)
struct KeyPair {
    public: RsaPublicKey,
    private: RsaPrivateKey,
}

/// 1. Geração de Chaves
fn generate_keys() -> KeyPair {
    let mut rng = OsRng;
    
    // Gera a chave privada com o tamanho especificado (2048 bits)
    let priv_key = RsaPrivateKey::new(&mut rng, KEY_SIZE_BITS)
        .expect("Falha ao gerar a chave RSA privada");
    
    // Deriva a chave pública a partir da privada
    let pub_key = RsaPublicKey::from(&priv_key);

    println!("\n✅ Chaves RSA geradas com sucesso ({} bits).", KEY_SIZE_BITS);
    
    // Demonstração da exportação da chave pública (Formato PKCS#8 PEM)
    let pub_pem = pub_key.to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .expect("Falha ao exportar chave pública");
    println!("--- Chave Pública (Início) ---\n{}", pub_pem);
    
    KeyPair { public: pub_key, private: priv_key }
}

/// 2. Criptografia (Usando a Chave Pública)
fn encrypt_message(public_key: &RsaPublicKey, message: &str) -> String {
    let mut rng = OsRng;
    
    // Esquema de preenchimento (padding) OAEP com SHA-256
    let padding = Oaep::new::<Sha256>();
    
    // Criptografa os dados (em bytes)
    let encrypted_data = public_key.encrypt(&mut rng, padding, message.as_bytes())
        .expect("Falha ao criptografar a mensagem");
    
    // Converte o texto cifrado (bytes) para uma string Base64 para exibição
    base64::encode(encrypted_data)
}

/// 3. Descriptografia (Usando a Chave Privada)
fn decrypt_message(private_key: &RsaPrivateKey, encrypted_b64: &str) -> String {
    
    // Converte a string Base64 de volta para bytes
    let encrypted_data = base64::decode(encrypted_b64)
        .expect("Falha ao decodificar a string Base64");

    // Esquema de preenchimento (padding) OAEP com SHA-256
    let padding = Oaep::new::<Sha256>();

    // Descriptografa os dados (em bytes)
    let decrypted_data = private_key.decrypt(padding, &encrypted_data)
        .expect("Falha ao descriptografar a mensagem (Chave Privada Incorreta ou Dados Corrompidos)");

    // Converte os bytes descriptografados de volta para uma string
    String::from_utf8(decrypted_data)
        .expect("Falha ao converter bytes para string UTF-8")
}


fn main() {
    let original_message = "Esta é uma mensagem secreta para ser criptografada e descriptografada.";

    println!("--- Início da Demonstração RSA ---");
    println!("Mensagem Original: \"{}\"", original_message);

 
    let keys = generate_keys();
    

    println!("\n--- CRIPTOGRAFIA ---");
    let encrypted_b64 = encrypt_message(&keys.public, original_message);
    println!("Texto Cifrado (Base64): {}", encrypted_b64);
    

    println!("\n--- DESCRIPTOGRAFIA ---");
    let decrypted_message = decrypt_message(&keys.private, &encrypted_b64);
    println!("Mensagem Descriptografada: \"{}\"", decrypted_message);

    assert_eq!(original_message, decrypted_message);
    println!("\n✅ Verificação final: Mensagem Original == Mensagem Descriptografada");
    println!("--- Demonstração RSA Concluída ---");
}





