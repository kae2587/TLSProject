#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "consts.h"
#include "io.h"
#include "libsecurity.h"

int state_sec = 0;     // Current state for handshake
char* hostname = NULL; // For client: storing inputted hostname
EVP_PKEY* priv_key = NULL; // The current party’s private key 
tlv* client_hello = NULL; // Store TLC messages
tlv* server_hello = NULL;
tlv* finished_tlv = NULL;

uint8_t* MACKEY = NULL;
uint8_t* ENCKEY = NULL;

uint8_t ts[1000] = {0};
uint16_t ts_len = 0;

uint8_t finished_buf[1024];
ssize_t finished_len = 0;

bool inc_mac = false;  // For testing only: send incorrect MACs

// Sets up the initial security handshake state
void init_sec(int initial_state, char* host, bool bad_mac) {
    state_sec = initial_state;
    hostname = host;
    inc_mac = bad_mac;
    init_io();

    if (state_sec == CLIENT_CLIENT_HELLO_SEND) {
        generate_private_key(); // Load client's private key
        //load_certificate("client.cert"); // Load client's certificate (fills certificate, cert_size)
        derive_public_key();  // create the public key with the generated private key

    } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {
    //    load_private_key("server.key");                     // Server loads its private key
    //     load_ca_public_key("ca.pub");   
        print("Initializing server security context...");

        // Load private key (used to sign Server Hello)
        load_private_key("server_key.bin");

      //  load_private_key("../source/keys/server_key.bin");
    
        // Load server certificate (will be included in Server Hello)
        load_certificate("server_cert.bin");

       // load_certificate("../source/keys/server_cert.bin");
    
        // Generate ephemeral EC key pair for this session (used in Server Hello)
        generate_private_key();  // this sets ec_priv_key internally
        derive_public_key();     // this sets public_key and pub_key_size

    }
}

// This function is called when you're about to send a message (in TLV) in the current state.
ssize_t input_sec(uint8_t* buf, size_t max_length) {
    UNUSED(max_length);
    switch (state_sec) {
    case CLIENT_CLIENT_HELLO_SEND: {
        print("SEND CLIENT HELLO");
        // 1) Nonce TLV
        uint8_t nonce[NONCE_SIZE];
        generate_nonce(nonce, NONCE_SIZE);
        tlv* nonce_tlv = create_tlv(NONCE);
        add_val(nonce_tlv, nonce, NONCE_SIZE);

        // 2) Public-Key TLV
        tlv* pk_tlv = create_tlv(PUBLIC_KEY);
        add_val(pk_tlv, public_key, pub_key_size);

        // 3) Client-Hello TLV
        client_hello = create_tlv(CLIENT_HELLO);
        add_tlv(client_hello, nonce_tlv);
        add_tlv(client_hello, pk_tlv);

        ssize_t len = serialize_tlv(buf, client_hello);
        state_sec = CLIENT_SERVER_HELLO_AWAIT;
        
        return len;
    }

    case SERVER_SERVER_HELLO_SEND: {
    print("SEND SERVER HELLO");

    // 1) Nonce TLV
    uint8_t nonce[NONCE_SIZE];
    generate_nonce(nonce, NONCE_SIZE);
    tlv* nonce_tlv = create_tlv(NONCE);
    add_val(nonce_tlv, nonce, NONCE_SIZE);
    
    // 2) Load certificate
    load_certificate("server_cert.bin");

     //load_certificate("../source/keys/server_cert.bin");
    
    tlv* cert_tlv = create_tlv(CERTIFICATE);
    add_val(cert_tlv, certificate, cert_size);

    // 3) Generate ephemeral key pair and public key TLV
    generate_private_key();
    derive_public_key();

    printf("Server ephemeral public key (%zu bytes):\n", pub_key_size);
    print_hex(public_key, pub_key_size);

    // uint8_t* pubKey = return_public_key();

     tlv* pk_tlv = create_tlv(PUBLIC_KEY);
     add_val(pk_tlv, public_key, pub_key_size);

    // 4) Sign client_hello || nonce || cert || pubkey
    uint8_t client_hello_buf[2048];
    size_t client_hello_len = serialize_tlv(client_hello_buf, client_hello);
     
    uint8_t nonce_tlv_buf[64];
    uint8_t cert_tlv_buf[1024];
    uint8_t pk_tlv_buf[512];

    size_t nonce_len = serialize_tlv(nonce_tlv_buf, nonce_tlv);
    size_t cert_len = serialize_tlv(cert_tlv_buf, cert_tlv);
    size_t pk_len = serialize_tlv(pk_tlv_buf, pk_tlv);

    size_t sig_data_len = client_hello_len + nonce_len + cert_len + pk_len;
    uint8_t* sig_data = malloc(sig_data_len);
    size_t offset = 0;

    memcpy(sig_data + offset, client_hello_buf, client_hello_len); offset += client_hello_len;
    memcpy(sig_data + offset, nonce_tlv_buf, nonce_len); offset += nonce_len;
    memcpy(sig_data + offset, cert_tlv_buf, cert_len); offset += cert_len;
    memcpy(sig_data + offset, pk_tlv_buf, pk_len);




    uint8_t signature[256];
    load_private_key("./server_key.bin");
     //load_private_key("../source/keys/server_key.bin");


    size_t sig_len = sign(signature, sig_data, sig_data_len);

    // ► Dump the raw signature bytes to stderr (or stdout):
    printf("Handshake signature (%zu bytes):\n", sig_len);
    print_hex(signature, sig_len);


    tlv* sig_tlv = create_tlv(HANDSHAKE_SIGNATURE);
    add_val(sig_tlv, signature, sig_len);
    free(sig_data);






    // 5) Server Hello TLV
    server_hello = create_tlv(SERVER_HELLO);
    add_tlv(server_hello, nonce_tlv);
    add_tlv(server_hello, cert_tlv);
    add_tlv(server_hello, pk_tlv);
    add_tlv(server_hello, sig_tlv);
    

    // 6) Derive shared secret using client's public key
    tlv* client_pubkey_tlv = client_hello->children[1];
    load_peer_public_key(client_pubkey_tlv->val, client_pubkey_tlv->length);
    derive_secret();
    

    // 7) Derive enc/mac keys using client_hello || server_hello as salt
    uint8_t server_hello_bytes[2048];
    size_t server_hello_len = serialize_tlv(server_hello_bytes, server_hello);

    uint8_t* salt = malloc(client_hello_len + server_hello_len);
    memcpy(salt, client_hello_buf, client_hello_len);
    memcpy(salt + client_hello_len, server_hello_bytes, server_hello_len);

    derive_keys(salt, client_hello_len + server_hello_len);

        // Now retrieve your keys
    MACKEY = return_mac_key();  // This must match the server’s MAC key
    ENCKEY = return_enc_key();  // This must match the server’s ENC key

        uint8_t combined_buf[4096];
        memcpy(combined_buf, client_hello_buf, client_hello_len);
        memcpy(combined_buf + client_hello_len, server_hello_bytes, server_hello_len);
        size_t combined_len = client_hello_len + server_hello_len;


    uint8_t digest[32];  // SHA-256 output is 32 bytes
    hmac(digest, combined_buf, combined_len);
    free(salt);

    state_sec = SERVER_FINISHED_AWAIT;
    // 8) Serialize and return

    return serialize_tlv(buf, server_hello);
    }
    case CLIENT_FINISHED_SEND: {
        print("SEND FINISHED");
        
        // Serialize and send the finished message
        // ssize_t len = serialize_tlv(buf, finished_tlv);

        // state_sec = DATA_STATE;
        // return len;

        state_sec = DATA_STATE;
        return serialize_tlv(buf, finished_tlv);
    }
    case DATA_STATE: {
        // Read data from stdin using input_io
        uint8_t plaintext[1024];  // Temporary buffer
        ssize_t data_len = input_io(plaintext, get_max_plaintext_size(1012));
        
        if (data_len <= 0) {
            return 0; // No data to send
        }
        
        // Generate IV
        uint8_t iv[IV_SIZE];
        generate_nonce(iv, IV_SIZE);
        tlv* iv_tlv = create_tlv(IV);
        add_val(iv_tlv, iv, IV_SIZE);
        
        // Encrypt the data
        uint8_t ciphertext[2048];
        size_t cipher_len = encrypt_data(iv, ciphertext, plaintext, data_len);
        tlv* cipher_tlv = create_tlv(CIPHERTEXT);
        add_val(cipher_tlv, ciphertext, cipher_len);
        
        // Calculate MAC over IV + Ciphertext (with TLV headers)
        uint8_t iv_buf[32];
        uint8_t cipher_buf[2048];
        size_t iv_buf_len = serialize_tlv(iv_buf, iv_tlv);
        size_t cipher_buf_len = serialize_tlv(cipher_buf, cipher_tlv);
        
        uint8_t mac_input[2048];
        memcpy(mac_input, iv_buf, iv_buf_len);
        memcpy(mac_input + iv_buf_len, cipher_buf, cipher_buf_len);
        
        uint8_t digest[MAC_SIZE];
        hmac(digest, mac_input, iv_buf_len + cipher_buf_len);
        
        // Handle incorrect MAC for testing
        if (inc_mac) {
            digest[0] ^= 0x01; // Flip a bit to make MAC incorrect
        }
        
        tlv* mac_tlv = create_tlv(MAC);
        add_val(mac_tlv, digest, MAC_SIZE);
        
        // Create DATA TLV
        tlv* data_tlv = create_tlv(DATA);
        add_tlv(data_tlv, iv_tlv);
        add_tlv(data_tlv, cipher_tlv);
        add_tlv(data_tlv, mac_tlv);
        
        ssize_t len = serialize_tlv(buf, data_tlv);
        
        // Clean up
        free_tlv(data_tlv);
        
        return len;
    }
    default:
        return 0;
    }
}





// This function is called when you've received a message and need to handle it.
void output_sec(uint8_t* buf, size_t length) {
    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: { // Server is waiting for a Client Hello
        client_hello = deserialize_tlv(buf, length);
        
        break;
    }

    case CLIENT_SERVER_HELLO_AWAIT: {

    print("RECEIVED SERVER HELLO");


     server_hello = deserialize_tlv(buf, length);

    // tlv* server_nonce_tlv = server_hello->children[0];
    // tlv* certificate_tlv  = server_hello->children[1];
    // tlv* ephemeral_pk_tlv = server_hello->children[2];
    // tlv* signature_tlv    = server_hello->children[3];

    tlv* server_nonce_tlv = get_tlv(server_hello, NONCE);  
    tlv* certificate_tlv   = get_tlv(server_hello, CERTIFICATE);     
    tlv* ephemeral_pk_tlv    = get_tlv(server_hello, PUBLIC_KEY);      
    tlv* signature_tlv      = get_tlv(server_hello, SIGNATURE);       
    



        //actual nonce value 
        uint8_t* server_nonce = server_nonce_tlv->val;
        //length of the nonce
        size_t nonce_len = server_nonce_tlv->length;



    tlv* cert_dns_name_tlv = get_tlv(certificate_tlv, DNS_NAME);  // type 0xA1
    tlv* cert_pubkey_tlv   = get_tlv(certificate_tlv, PUBLIC_KEY);     // type 0x02
    tlv* cert_sig_tlv      = get_tlv(certificate_tlv, SIGNATURE);       // type 0xA2


    uint8_t* ephemeral_key = ephemeral_pk_tlv->val;
    size_t ephemeral_len = ephemeral_pk_tlv->length;
    // load_peer_public_key(ephemeral_key, ephemeral_len);
    load_ca_public_key("ca_public_key.bin");


    // Actual values stored in the certificate
    uint8_t* dns_val  = cert_dns_name_tlv->val;
    size_t dns_len    = cert_dns_name_tlv->length;
    uint8_t* pk_val   = cert_pubkey_tlv->val;
    size_t pk_len     = cert_pubkey_tlv->length;
    uint8_t* sig_val  = cert_sig_tlv->val;
    size_t sig_len    = cert_sig_tlv->length;


        uint8_t buf[512];
        size_t offset = 0;
        // Serialize the TLVs
        // The CA signed the full TLV of each child, not just the value of each chile
        ssize_t len1 = serialize_tlv(buf + offset, cert_dns_name_tlv);
        if (len1 < 0) exit(1);
        offset += len1;

        ssize_t len2 = serialize_tlv(buf + offset, cert_pubkey_tlv);
        if (len2 < 0) exit(1);
        offset += len2;

        size_t total_len = offset;

        // replicated the data that the server signed over in buf and verify will compute the signature 
        // and compare it to sig_val
        if (!verify(sig_val, sig_len, buf, total_len, ec_ca_public_key)) {
            fprintf(stderr, "Signature is not valid\n");
            exit(1);
        } else {
            printf("Works\n");
        }


    //Check that the certifcate has a valid DNS name that matches the client argument
        char* cert_dns_str = strndup((char*)dns_val, dns_len);
        if (strcmp(cert_dns_str, hostname) != 0) {
            fprintf(stderr, "Error: DNS name mismatch — expected \"%s\", got \"%s\"\n", hostname, cert_dns_str);
            free(cert_dns_str);
            exit(2);
        }


// replicated the data that the server signed over in buf2 in the handshake signatureand check with the signature that was passed
    // Actual value of the signature
//     uint8_t* signature = signature_tlv->val;
//     size_t signature_len  = signature_tlv->length;

//    uint8_t buf2[3000];
//     size_t offset2 = 0;

//     ssize_t len_client = serialize_tlv(buf2 + offset2, client_hello);
//     if (len_client < 0) exit(1);
//     offset2 += len_client;

//     ssize_t len_nonce = serialize_tlv(buf2 + offset2, server_nonce_tlv);
//     if (len_nonce < 0) exit(1);
//     offset2 += len_nonce;

//     ssize_t len_cert = serialize_tlv(buf2 + offset2, certificate_tlv);
//     if (len_cert < 0) exit(1);
//     offset2 += len_cert;

//     size_t len_ephemeral = serialize_tlv(buf2 + offset2, ephemeral_pk_tlv);
//     if (len_ephemeral < 0) exit(1);
//     offset2 += len_ephemeral;



        // printf("Handshake signature data (%zu bytes):\n", offset2);
        // print_hex(buf2, offset2);



    // Take some public key sent over the wire and load it as the peer’s public key
   // load_peer_public_key(cert_pubkey_tlv->val, cert_pubkey_tlv->length);

   // load_peer_public_key(ephemeral_key, ephemeral_len);

    // if (!verify(signature, signature_len, buf2, offset2, ec_peer_public_key)) {
    //     // fprintf(stderr, "❌ Handshake signature is invalid\n");
    //     exit(3);
    // } 





    load_peer_public_key(ephemeral_key, ephemeral_len);
    
// Implement the message that will be sent to the server
    uint8_t ch_buf[2048];
    ssize_t ch_len = serialize_tlv(ch_buf, client_hello);
    if (ch_len < 0) exit(1);

    

    uint8_t sh_buf[2048];
    ssize_t sh_len = serialize_tlv(sh_buf, server_hello);
    if (sh_len < 0) exit(1);




    // fprintf(stderr, "\n📦 Serialized server_hello (%zd bytes):\n", sh_len);
    // print_hex(sh_buf, sh_len);  // Or your own `print_tlv_bytes(sh_buf, sh_len);`

    uint8_t combined_buf[4096];  
    memcpy(combined_buf, ch_buf, ch_len);
    memcpy(combined_buf + ch_len, sh_buf, sh_len);

    size_t combined_len = ch_len + sh_len;

 

 

 



    derive_secret();

    derive_keys(combined_buf, combined_len);

    // Now retrieve your keys
    MACKEY = return_mac_key();  // This must match the server’s MAC key
    ENCKEY = return_enc_key();  // This must match the server’s ENC key



uint8_t digest[32]; 
 hmac(digest, combined_buf, combined_len);





tlv* transcript_tlv = create_tlv(TRANSCRIPT);  // TRANSCRIPT is 0x04
add_val(transcript_tlv, digest, 32);           // Adds the HMAC digest


finished_tlv = create_tlv(FINISHED);           // FINISHED is 0x30
add_tlv(finished_tlv, transcript_tlv);         // Nest transcript_tlv inside

// ssize_t finished_len = serialize_tlv(finished_buf, finished_tlv);
// if (finished_len < 0) {
//     fprintf(stderr, "❌ Failed to serialize finished_tlv\n");
//     exit(1);
// }



// fprintf(stderr, "🖨️ Final Finished TLV:\n");
// print_tlv_bytes(finished_buf, finished_len);


    // printf("Finished TLV in output_sec\n");
    // printf("  Type: 0x%02x\n", finished_tlv->type);
    // printf("  Length: %zu\n", finished_tlv->length);

    // if ( finished_tlv->children[0]) {
    //     tlv* transcript = finished_tlv->children[0];
    //     printf("  └─ Transcript TLV\n");
    //     printf("     Type: 0x%02x\n", transcript->type);
    //     printf("     Length: %zu\n", transcript->length);
    //     printf("     Value (digest): ");
    //     for (size_t i = 0; i < transcript->length; ++i) {
    //         printf("%02x ", transcript->val[i]);
    //     }
    //     printf("\n");
    // }


// switch state so that client will send finish_tlv in input_sec
    state_sec = CLIENT_FINISHED_SEND;

    break;
}

    case SERVER_FINISHED_AWAIT: {
        print("RECEIVED FINISHED");
        
        // Deserialize the finished message
        tlv* finished = deserialize_tlv(buf, length);
        if (finished->type != FINISHED) {
            exit(6); // Unexpected message
        }
        
    tlv* received_tlv = finished->children[0];
    if (!received_tlv ||
        received_tlv->type != TRANSCRIPT ||
        received_tlv->length != MAC_SIZE) {
        exit(4); // Bad transcript format
    }
    const uint8_t* expected_digest = received_tlv->val;
    
    // 3) Re-build client_hello || server_hello
    uint8_t ch_buf[2048];
    ssize_t ch_len = serialize_tlv(ch_buf, client_hello);
    if (ch_len < 0) exit(1);

    uint8_t sh_buf[2048];
    ssize_t sh_len = serialize_tlv(sh_buf, server_hello);
    if (sh_len < 0) exit(1);

    size_t transcript_len = (size_t)ch_len + (size_t)sh_len;
    uint8_t* transcript_data = malloc(transcript_len);
    if (!transcript_data) exit(1);

    memcpy(transcript_data, ch_buf, ch_len);
    memcpy(transcript_data + ch_len,  sh_buf, sh_len);

    // 4) Verify HMAC
    if (!verify_hmac(expected_digest, transcript_data, transcript_len)) {
        free(transcript_data);
        exit(4);
    }
    free(transcript_data);

    // 5) Success → move to DATA_STATE
    state_sec = DATA_STATE;
    break;
    }


    case DATA_STATE: {

        tlv* data = deserialize_tlv(buf, length);
        if (data->type != DATA) {
            exit(6); // Unexpected message
        }
        
        // Extract IV, Ciphertext, and MAC
        tlv* iv_tlv = data->children[0];
        tlv* cipher_tlv = data->children[1]; 
        tlv* mac_tlv = data->children[2];
        
        if (iv_tlv->type != IV || cipher_tlv->type != CIPHERTEXT || mac_tlv->type != MAC) {
            exit(6); // Unexpected message format
        }
        
        // Verify MAC
        uint8_t iv_buf[32];
        uint8_t cipher_buf[2048];
        size_t iv_buf_len = serialize_tlv(iv_buf, iv_tlv);
        size_t cipher_buf_len = serialize_tlv(cipher_buf, cipher_tlv);
        
        uint8_t mac_input[2048];
        memcpy(mac_input, iv_buf, iv_buf_len);
        memcpy(mac_input + iv_buf_len, cipher_buf, cipher_buf_len);
        
        uint8_t expected_digest[MAC_SIZE];
        hmac(expected_digest, mac_input, iv_buf_len + cipher_buf_len);
        
        if (memcmp(mac_tlv->val, expected_digest, MAC_SIZE) != 0) {
            exit(5); // Bad MAC
        }
        
        // Decrypt data
        uint8_t plaintext[2048];
        size_t plain_len = decrypt_cipher(plaintext, cipher_tlv->val, cipher_tlv->length, iv_tlv->val);
        
        // Output decrypted data
        output_io(plaintext, plain_len);
        
        break;
    }
    default:
        break;
    }
}






    // case CLIENT_SERVER_HELLO_AWAIT: {

    // print("RECEIVED SERVER HELLO");


//      server_hello = deserialize_tlv(buf, length);

//     tlv* server_nonce_tlv = server_hello->children[0];
//     tlv* certificate_tlv  = server_hello->children[1];
//     tlv* ephemeral_pk_tlv = server_hello->children[2];
//     tlv* signature_tlv    = server_hello->children[3];

//     tlv* cert_dns_name_tlv = get_tlv(certificate_tlv, DNS_NAME);  // type 0xA1
//     tlv* cert_pubkey_tlv   = get_tlv(certificate_tlv, PUBLIC_KEY);     // type 0x02
//     tlv* cert_sig_tlv      = get_tlv(certificate_tlv, SIGNATURE);       // type 0xA2


//     // Actual values stored in the certificate
//     uint8_t* dns_val  = cert_dns_name_tlv->val;
//     size_t dns_len    = cert_dns_name_tlv->length;
//     uint8_t* pk_val   = cert_pubkey_tlv->val;
//     size_t pk_len     = cert_pubkey_tlv->length;
//     uint8_t* sig_val  = cert_sig_tlv->val;
//     size_t sig_len    = cert_sig_tlv->length;

//     uint8_t ch_buf[2048];
//     ssize_t ch_len = serialize_tlv(ch_buf, client_hello);
//     if (ch_len < 0) exit(1);

//     fprintf(stderr, "\n📦 Serialized client_hello Client(%zd bytes):\n", ch_len);
//     print_hex(ch_buf, ch_len);  // Or your own `print_tlv_bytes(ch_buf, ch_len);`

//     uint8_t sh_buf[2048];
//     ssize_t sh_len = serialize_tlv(sh_buf, server_hello);
//     if (sh_len < 0) exit(1);
//     // fprintf(stderr, "\n📦 Serialized server_hello (%zd bytes):\n", sh_len);
//     // print_hex(sh_buf, sh_len);  // Or your own `print_tlv_bytes(sh_buf, sh_len);`

//     uint8_t combined_buf[4096];  
//     memcpy(combined_buf, ch_buf, ch_len);
//     memcpy(combined_buf + ch_len, sh_buf, sh_len);

//     size_t combined_len = ch_len + sh_len;

//     printf("Combined Buffer (%zu bytes):\n", combined_len);
//     for (size_t i = 0; i < combined_len; ++i) {
//         printf("%02x ", combined_buf[i]);
//         if ((i + 1) % 16 == 0) printf("\n");  // Optional: newline every 16 bytes for readability
//     }
//     printf("\n");






 
//     load_peer_public_key(cert_pubkey_tlv->val, cert_pubkey_tlv->length);
//     derive_secret();

//     derive_keys(combined_buf, combined_len);

//     // Now retrieve your keys
//     MACKEY = return_mac_key();  // This must match the server’s MAC key
//     ENCKEY = return_enc_key();  // This must match the server’s ENC key

//     printf("Client MAC Key: ");
//     for (int i = 0; i < 32; ++i) {
//         printf("%02x ", MACKEY[i]);
//     }
//     printf("\n");

// uint8_t digest[32];  // SHA-256 output is 32 bytes
//  hmac(digest, combined_buf, combined_len);



//     // size_t transcript_len = (size_t)ch_len + (size_t)sh_len;
//     // uint8_t* transcript_data = malloc(transcript_len);
//     // if (!transcript_data) exit(1);

//     // memcpy(transcript_data, ch_buf, ch_len);
//     // memcpy(transcript_data + ch_len,  sh_buf, sh_len);

//     // // 4) Verify HMAC
//     // if (!verify_hmac(expected_digest, transcript_data, transcript_len)) {
//     //     free(transcript_data);
//     //     exit(4);
//     // }

// printf("Client Digest: ");
// for (int i = 0; i < 32; i++) {
//     printf("%02x ", digest[i]);
// }
// printf("\n");


// // 1. Create the Transcript TLV
// tlv* transcript_tlv = create_tlv(TRANSCRIPT);  // TRANSCRIPT is 0x04
// add_val(transcript_tlv, digest, 32);           // Adds the HMAC digest


// finished_tlv = create_tlv(FINISHED);           // FINISHED is 0x30
// add_tlv(finished_tlv, transcript_tlv);         // Nest transcript_tlv inside

// // ssize_t finished_len = serialize_tlv(finished_buf, finished_tlv);
// // if (finished_len < 0) {
// //     fprintf(stderr, "❌ Failed to serialize finished_tlv\n");
// //     exit(1);
// // }



// // fprintf(stderr, "🖨️ Final Finished TLV:\n");
// // print_tlv_bytes(finished_buf, finished_len);


//     // printf("Finished TLV in output_sec\n");
//     // printf("  Type: 0x%02x\n", finished_tlv->type);
//     // printf("  Length: %zu\n", finished_tlv->length);

//     // if ( finished_tlv->children[0]) {
//     //     tlv* transcript = finished_tlv->children[0];
//     //     printf("  └─ Transcript TLV\n");
//     //     printf("     Type: 0x%02x\n", transcript->type);
//     //     printf("     Length: %zu\n", transcript->length);
//     //     printf("     Value (digest): ");
//     //     for (size_t i = 0; i < transcript->length; ++i) {
//     //         printf("%02x ", transcript->val[i]);
//     //     }
//     //     printf("\n");
//     // }


// // switch state so that client will send finish_tlv in input_sec
//     state_sec = CLIENT_FINISHED_SEND;

//     break;
// }