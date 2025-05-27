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

uint8_t ts[1000] = {0};
uint16_t ts_len = 0;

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
    }
}

// This function is called when you're about to send a message (in TLV) in the current state.
ssize_t input_sec(uint8_t* buf, size_t max_length) {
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
         break;
    }
    case SERVER_SERVER_HELLO_SEND: {
        print("SEND SERVER HELLO");
        break;
    }
    case CLIENT_FINISHED_SEND: {
        print("SEND FINISHED");
        break;
    }
    case DATA_STATE: {
        break;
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
        break;
    }
    case SERVER_FINISHED_AWAIT: {
         break;
    }
    case DATA_STATE: {
        tlv* data = deserialize_tlv(buf, length);
         break;
    }
    default:
        break;
    }
}