#include "consts.h"
#include "security.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>

//Converts a human-readable hostname (like "example.com") into a string-formatted IPv4 address (like "93.184.216.34")
void hostname_to_ip(const char* hostname, char* ip) {
    struct hostent* he = gethostbyname(hostname);
    if (!he || !he->h_addr_list[0]) {
        fprintf(stderr, "Error: Invalid hostname\n");
        exit(255);
    }
    strcpy(ip, inet_ntoa(*(struct in_addr*)he->h_addr_list[0]));
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <hostname> <port> [bad_mac]\n", argv[0]);
        exit(1);
    }

    // Resolve server address
    char addr[INET_ADDRSTRLEN] = {0};
    hostname_to_ip(argv[1], addr);
    int port = atoi(argv[2]);

    // Create and connect socket
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        exit(1);
    }
    struct sockaddr_in server_addr = {0};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port   = htons(port);
    inet_pton(AF_INET, addr, &server_addr.sin_addr);

    if (connect(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect");
        close(sockfd);
        exit(1);
    }

    // Initialize security state (client role)
    bool bad_mac = (argc > 3);
    init_sec(CLIENT_CLIENT_HELLO_SEND, argv[1], bad_mac);

    uint8_t buf[2048];
    ssize_t len;

    // Handshake loop
    while (state_sec != DATA_STATE) {
        if (state_sec == CLIENT_CLIENT_HELLO_SEND ||
            state_sec == CLIENT_FINISHED_SEND) {
            // Send next handshake message
            len = input_sec(buf, sizeof(buf));
            if (len <= 0) {
                fprintf(stderr, "Error: failed to serialize message\n");
                exit(1);
            }
            if (write(sockfd, buf, len) != len) {
                perror("write");
                exit(1);
            }
        } else {
            // Await and process incoming message
            len = read(sockfd, buf, sizeof(buf));
            if (len < 0) {
                perror("read");
                exit(1);
            }
            if (len == 0) {
                fprintf(stderr, "Connection closed by server\n");
                exit(1);
            }
            output_sec(buf, len);
        }
    }    // At this point, security handshake is complete and we're in DATA_STATE.
    // Now run the data I/O loop to send/receive application data.
    
    fd_set read_fds;
    int max_fd = sockfd > STDIN_FILENO ? sockfd : STDIN_FILENO;
    
    while (1) {
        FD_ZERO(&read_fds);
        FD_SET(sockfd, &read_fds);
        FD_SET(STDIN_FILENO, &read_fds);
        
        if (select(max_fd + 1, &read_fds, NULL, NULL, NULL) < 0) {
            perror("select");
            break;
        }
        
        // Check for data from network (to decrypt and output)
        if (FD_ISSET(sockfd, &read_fds)) {
            len = read(sockfd, buf, sizeof(buf));
            if (len <= 0) {
                break; // Connection closed or error
            }
            output_sec(buf, len);
        }
        
        // Check for data from stdin (to encrypt and send)
        if (FD_ISSET(STDIN_FILENO, &read_fds)) {
            len = input_sec(buf, sizeof(buf));
            if (len > 0) {
                if (write(sockfd, buf, len) != len) {
                    perror("write");
                    break;
                }
            }
        }
    }

    close(sockfd);
    return 0;
}




// #include "consts.h"
// #include "security.h"
// #include <arpa/inet.h>
// #include <netdb.h>
// #include <stdio.h>
// #include <stdlib.h>
// #include <string.h>
// #include <sys/socket.h>
// #include <unistd.h>
// #include <sys/fcntl.h>
// #include <errno.h>

// // Converts a human-readable hostname (like "example.com") into a string-formatted IPv4 address (like "93.184.216.34")
// void hostname_to_ip(const char* hostname, char* ip) {
//     struct hostent* he;
//     struct in_addr** addr_list;

//     if ((he = gethostbyname(hostname)) == NULL) {
//         fprintf(stderr, "Error: Invalid hostname\n");
//         exit(255);
//     }

//     addr_list = (struct in_addr**) he->h_addr_list;

//     for (int i = 0; addr_list[i] != NULL; i++) {
//         strcpy(ip, inet_ntoa(*addr_list[i]));
//         return;
//     }

//     fprintf(stderr, "Error: Invalid hostname\n");
//     exit(255);
// }

// int main(int argc, char** argv) {

//     if (argc < 3) {
//         fprintf(stderr, "Usage: client <hostname> <port> \n");
//         exit(1);
//     }

//     /* Create sockets */
//     int sockfd = socket(AF_INET, SOCK_STREAM, 0);
//     // use IPv4  use UDP

//     /* Construct server address */
//     // Converts the hostname to an IP address string, Sets the server's IP and port number in big-endian format (network byte order)
//     struct sockaddr_in server_addr;
//     server_addr.sin_family = AF_INET; // use IPv4
//     char addr[100] = {0};
//     hostname_to_ip(argv[1], addr);
//     server_addr.sin_addr.s_addr = inet_addr(addr);
//     // Set sending port
//     int PORT = atoi(argv[2]);
//     server_addr.sin_port = htons(PORT); // Big endian

//     // Calls security module initializer in security.c
//     init_sec(CLIENT_CLIENT_HELLO_SEND, argv[1], argc > 3);
//     // Connect to server
//     // connect()

//     // Set the socket nonblocking
//     int flags = fcntl(sockfd, F_GETFL);
//     flags |= O_NONBLOCK;
//     fcntl(sockfd, F_SETFL, flags);
//     setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &(int) {1}, sizeof(int));
//     setsockopt(sockfd, SOL_SOCKET, SO_REUSEPORT, &(int) {1}, sizeof(int));



//     uint8_t buf[2048];
//     ssize_t len;

//     while (state_sec != DATA_STATE) {
//         // Will be an infinite loop rn
//             if (state_sec == CLIENT_CLIENT_HELLO_SEND){
//             len = input_sec(buf, sizeof(buf));
//                 if (len <= 0) {
//                     fprintf(stderr, "Error: failed to serialize message\n");
//                     exit(1);
//                 }
//                 if (write(sockfd, buf, len) != len) {
//                     perror("write");
//                     exit(1);
//                 }


//             }



//         // receive data
//         // send data
//     }
//     //close the socket on termination
//     close(sockfd);
//     return 0;
// }



