// #include "consts.h"
// #include "security.h"
// #include <arpa/inet.h>
// #include <stdio.h>
// #include <stdlib.h>
// #include <sys/socket.h>
// #include <unistd.h>
// #include <errno.h>
// #include <sys/fcntl.h>

// int main(int argc, char** argv) {
//     if (argc < 2) {
//         fprintf(stderr, "Usage: server <port>\n");
//         exit(1);
//     }

//     /* Create sockets */
//     int sockfd = socket(AF_INET, SOCK_STREAM, 0);
//     // use IPv4  use UDP

//     /* Construct our address */
//     struct sockaddr_in server_addr;
//     server_addr.sin_family = AF_INET; // use IPv4
//     server_addr.sin_addr.s_addr =
//         INADDR_ANY; // accept all connections
//                     // same as inet_addr("0.0.0.0")
//                     // "Address string to network bytes"
//     // Set receiving port
//     int PORT = atoi(argv[1]);
//     server_addr.sin_port = htons(PORT); // Big endian

//     // Let operating system know about our config */
//     bind(sockfd, (struct sockaddr*) &server_addr, sizeof(server_addr));

//     // Listen for new clients
//     // listen()

//     struct sockaddr_in client_addr; // Same information, but about client
//     socklen_t client_size = sizeof(client_addr);

//     // Accept client connection
//     // clientfd = accept()

//     // Set the socket nonblocking
//     // int flags = fcntl(clientfd, F_GETFL);
//     // flags |= O_NONBLOCK;
//     // fcntl(clientfd, F_SETFL, flags);
//     // setsockopt(clientfd, SOL_SOCKET, SO_REUSEADDR, &(int) {1}, sizeof(int));
//     // setsockopt(clientfd, SOL_SOCKET, SO_REUSEPORT, &(int) {1}, sizeof(int));

//     init_sec(SERVER_CLIENT_HELLO_AWAIT, NULL, argc > 2);
//     // while (clientfd) {
//     //     // receive data
//     //     // send data
//     // }
//     // close(clientfd);
//     // close(sockfd);
//     // return 0;
// }


#include "consts.h"
#include "security.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        exit(1);
    }
    int port = atoi(argv[1]);

    // 1) Create socket
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        exit(1);
    }

    // 2) Bind to port
    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);
    if (bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        exit(1);
    }

    // 3) Listen
    if (listen(listen_fd, 1) < 0) {
        perror("listen");
        exit(1);
    }
    fprintf(stderr, "Server listening on port %d\n", port);

    // 4) Accept one client
    int client_fd = accept(listen_fd, NULL, NULL);
    if (client_fd < 0) {
        perror("accept");
        exit(1);
    }
    fprintf(stderr, "Client connected\n");

    // 5) Initialize security layer in SERVER mode
    init_sec(SERVER_CLIENT_HELLO_AWAIT, NULL, false);

    uint8_t buf[2048];
    ssize_t len;
    socklen_t addr_size = sizeof(struct sockaddr_in);    // 6) Handshake loop
    while (state_sec != DATA_STATE) {
        if (state_sec == SERVER_CLIENT_HELLO_AWAIT ||
            state_sec == SERVER_FINISHED_AWAIT) {
            // read the next message
            len = recvfrom(client_fd, &buf, sizeof(buf), 0,
            (struct sockaddr*) &addr, &addr_size);
            if (len > 0) {
                output_sec(buf, len);
                if (state_sec == SERVER_CLIENT_HELLO_AWAIT) {
                    state_sec = SERVER_SERVER_HELLO_SEND;
                }
            }
        } else {
            // send the next handshake message
            len = input_sec(buf, sizeof(buf));
            if (len <= 0) {
                fprintf(stderr, "serialize failed\n");
                exit(1);
            } else {
                int status = sendto(client_fd, buf, len, 0,
                                (struct sockaddr*) &addr, addr_size);
                fprintf(stderr, "status: %d\n", status);
            }
        }
    }

    fprintf(stderr, "Handshake complete — now in DATA_STATE\n");

    // 7) Application I/O loop for encrypted data transfer
    fd_set read_fds;
    int max_fd = client_fd > STDIN_FILENO ? client_fd : STDIN_FILENO;
    
    while (1) {
        FD_ZERO(&read_fds);
        FD_SET(client_fd, &read_fds);
        FD_SET(STDIN_FILENO, &read_fds);
        
        if (select(max_fd + 1, &read_fds, NULL, NULL, NULL) < 0) {
            perror("select");
            break;
        }
        
        // Check for data from network (to decrypt and output)
        if (FD_ISSET(client_fd, &read_fds)) {
            len = recvfrom(client_fd, buf, sizeof(buf), 0,
                          (struct sockaddr*) &addr, &addr_size);
            if (len <= 0) {
                break; // Connection closed or error
            }
            output_sec(buf, len);
        }
        
        // Check for data from stdin (to encrypt and send)
        if (FD_ISSET(STDIN_FILENO, &read_fds)) {
            len = input_sec(buf, sizeof(buf));
            if (len > 0) {
                if (sendto(client_fd, buf, len, 0,
                          (struct sockaddr*) &addr, addr_size) != len) {
                    perror("sendto");
                    break;
                }
            }
        }
    }

    close(client_fd);
    close(listen_fd);
    return 0;
}
