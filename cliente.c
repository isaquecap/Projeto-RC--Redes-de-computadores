#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <sys/time.h>
#include <signal.h>
#include <stdint.h>
#include <errno.h>


#define BUF_SIZE 1024
#define MULTICAST_PORT 9001
#define MULTICAST_ADDR "224.0.0.1"
#define MAX_RETRIES 5
#define DEFAULT_BASE_TIMEOUT 100  // milissegundos

// Estrutura para a mensagem de configuração
typedef struct {
    uint8_t enable_retransmission; // 0 = Desativado, 1 = Ativado
    uint8_t enable_backoff;        // 0 = Desativado, 1 = Ativado
    uint8_t enable_sequence;       // 0 = Desativado, 1 = Ativado
    uint16_t base_timeout;         // Tempo base para timeouts (ms)
    uint8_t max_retries;           // Número máximo de retransmissões
} ConfigMessage;

// Estrutura para a mensagem de registro
typedef struct {
    char psk[64]; // Chave pré-definida para autenticação
} RegisterMessage;

// Cabeçalho do protocolo PowerUDP
typedef struct {
    uint32_t seq_num;      // Número de sequência
    uint8_t type;          // Tipo de mensagem (0=DATA, 1=ACK, 2=NAK)
    uint16_t checksum;     // Checksum para verificação de integridade
} PowerUDPHeader;

// Estrutura para estatísticas da última mensagem
typedef struct {
    int retransmissions;   // Número de retransmissões
    int delivery_time;     // Tempo de entrega em ms
} MessageStats;

// Variáveis globais
ConfigMessage current_config = {1, 1, 1, 100, 3}; // Valores padrão
uint32_t next_seq_num = 0;  // Próximo número de sequência a ser usado
int server_socket = -1;    // Socket de conexão com o servidor
int udp_socket = -1;       // Socket UDP para PowerUDP
int multicast_socket = -1; // Socket para receber multicast
MessageStats last_stats = {0, 0}; // Estatísticas da última mensagem
int packet_loss_probability = 0;  // Probabilidade de perda de pacotes (0-100)
pthread_mutex_t config_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_t multicast_thread;
int running = 1;

// Protótipos de funções
int init_protocol(const char *server_ip, int server_port, const char *psk);
void close_protocol();
int request_protocol_config(int enable_retransmission, int enable_backoff,
                          int enable_sequence, uint16_t base_timeout, uint8_t max_retries);
int send_message(const char *destination, const char *message, int len);
int receive_message(char *buffer, int bufsize);
int get_last_message_stats(int *retransmissions, int *delivery_time);
void inject_packet_loss(int probability);
void *listen_multicast(void *arg);
uint16_t calculate_checksum(const void *data, size_t length);
void print_config();

// Função para tratar erros
void erro(char *msg) {
    perror(msg);
    exit(-1);
}

// Thread para escutar mensagens multicast do servidor
void *listen_multicast(void *arg) {
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);
    char buffer[BUF_SIZE];
    
    while (running) {
        // Recebe mensagem multicast
        int len = recvfrom(multicast_socket, buffer, BUF_SIZE, 0,
                          (struct sockaddr *)&addr, &addrlen);
        
        if (len > 0 && len == sizeof(ConfigMessage)) {
            // Atualiza a configuração com mutex para evitar race conditions
            pthread_mutex_lock(&config_mutex);
            memcpy(&current_config, buffer, sizeof(ConfigMessage));
            pthread_mutex_unlock(&config_mutex);
            
            printf("\n[MULTICAST] Nova configuração recebida do servidor: ");
            print_config();
            printf("\n> ");
            fflush(stdout);  // Garantir que o prompt é mostrado novamente
        }
    }
    
    return NULL;
}

// Inicializa o protocolo PowerUDP
int init_protocol(const char *server_ip, int server_port, const char *psk) {
    struct sockaddr_in addr;
    struct hostent *hostPtr;
    char buffer[BUF_SIZE];
    RegisterMessage reg_msg;
    
    // 1. Conectar ao servidor via TCP
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(server_port);
    
    if ((hostPtr = gethostbyname(server_ip)) == NULL)
        erro("Endereço do servidor inválido");
    
    memcpy(&addr.sin_addr, hostPtr->h_addr, hostPtr->h_length);
    
    if ((server_socket = socket(AF_INET, SOCK_STREAM, 0)) == -1)
        erro("Erro ao criar socket TCP");
    
    if (connect(server_socket, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        erro("Erro ao conectar ao servidor");
    
    // Recebe mensagem de boas-vindas
    read(server_socket, buffer, sizeof(buffer) - 1);
    printf("%s", buffer);
    
    // 2. Enviar registro com PSK
    memset(&reg_msg, 0, sizeof(reg_msg));
    strncpy(reg_msg.psk, psk, sizeof(reg_msg.psk) - 1);
    
    if (write(server_socket, &reg_msg, sizeof(reg_msg)) < 0)
        erro("Erro ao enviar registro");
    
    // Recebe resposta do registro
    memset(buffer, 0, sizeof(buffer));
    if (read(server_socket, buffer, sizeof(buffer) - 1) <= 0)
        erro("Erro ao receber resposta do registro");
    
    printf("%s", buffer);
    
    // Recebe configuração inicial
    if (read(server_socket, &current_config, sizeof(ConfigMessage)) <= 0)
        erro("Erro ao receber configuração inicial");
    
    printf("Configuração inicial recebida: ");
    print_config();
    printf("\n");
    
    // 3. Criar socket UDP para o PowerUDP
    if ((udp_socket = socket(AF_INET, SOCK_DGRAM, 0)) == -1)
        erro("Erro ao criar socket UDP");
    
    // Configurar socket para reuso de endereço
    int reuse = 1;
    if (setsockopt(udp_socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0)
        erro("Erro ao configurar socket UDP para reuso");
    
    // Configurar timeout para recepção
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 500000;  // 500ms
    if (setsockopt(udp_socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        erro("Erro ao configurar timeout do socket UDP");
    
    // Fazer o bind do socket UDP
    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = INADDR_ANY;
    local_addr.sin_port = htons(0);  // Deixa o sistema escolher uma porta
    
    if (bind(udp_socket, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0)
        erro("Erro ao fazer bind do socket UDP");
    
    // 4. Configurar multicast
    struct ip_mreq mreq;
    
    if ((multicast_socket = socket(AF_INET, SOCK_DGRAM, 0)) < 0)
        erro("Erro ao criar socket multicast");
    
    // Configurar socket para reuso de endereço
    if (setsockopt(multicast_socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0)
        erro("Erro ao configurar socket multicast para reuso");
    
    // Fazer bind na porta multicast
    struct sockaddr_in mcast_addr;
    memset(&mcast_addr, 0, sizeof(mcast_addr));
    mcast_addr.sin_family = AF_INET;
    mcast_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    mcast_addr.sin_port = htons(MULTICAST_PORT);
    
    if (bind(multicast_socket, (struct sockaddr *)&mcast_addr, sizeof(mcast_addr)) < 0)
        erro("Erro ao fazer bind do socket multicast");
    
    // Juntar-se ao grupo multicast
    mreq.imr_multiaddr.s_addr = inet_addr(MULTICAST_ADDR);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    
    if (setsockopt(multicast_socket, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0)
        erro("Erro ao juntar-se ao grupo multicast");
    
    // 5. Iniciar thread para escutar multicast
    running = 1;
    if (pthread_create(&multicast_thread, NULL, listen_multicast, NULL) != 0)
        erro("Erro ao criar thread multicast");
    
    return 0;
}

// Encerra o protocolo PowerUDP
void close_protocol() {
    // Parar thread multicast
    running = 0;
    if (multicast_thread) {
        pthread_cancel(multicast_thread);
        pthread_join(multicast_thread, NULL);
    }
    
    // Fechar sockets
    if (server_socket != -1) {
        close(server_socket);
        server_socket = -1;
    }
    
    if (udp_socket != -1) {
        close(udp_socket);
        udp_socket = -1;
    }
    
    if (multicast_socket != -1) {
        // Sair do grupo multicast
        struct ip_mreq mreq;
        mreq.imr_multiaddr.s_addr = inet_addr(MULTICAST_ADDR);
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        
        setsockopt(multicast_socket, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq, sizeof(mreq));
        close(multicast_socket);
        multicast_socket = -1;
    }
    
    printf("Protocolo encerrado.\n");
}

// Solicita mudança na configuração do protocolo
int request_protocol_config(int enable_retransmission, int enable_backoff,
                          int enable_sequence, uint16_t base_timeout, uint8_t max_retries) {
    ConfigMessage new_config;
    
    new_config.enable_retransmission = enable_retransmission ? 1 : 0;
    new_config.enable_backoff = enable_backoff ? 1 : 0;
    new_config.enable_sequence = enable_sequence ? 1 : 0;
    new_config.base_timeout = base_timeout;
    new_config.max_retries = max_retries;
    
    // Envia a nova configuração para o servidor
    if (write(server_socket, &new_config, sizeof(new_config)) < 0) {
        perror("Erro ao enviar nova configuração");
        return -1;
    }
    
    // Recebe confirmação do servidor
    char buffer[BUF_SIZE];
    if (read(server_socket, buffer, sizeof(buffer) - 1) <= 0) {
        perror("Erro ao receber confirmação da configuração");
        return -1;
    }
    
    printf("%s", buffer);
    return 0;
}

// Calcula o checksum para verificação de integridade
uint16_t calculate_checksum(const void *data, size_t length) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t sum = 0;
    
    // Soma todos os bytes
    for (size_t i = 0; i < length; i++) {
        sum += p[i];
    }
    
    // Retorna o complemento de 16 bits
    return (uint16_t)(~(sum & 0xFFFF));
}

// Simula perda de pacotes para teste
int should_drop_packet() {
    if (packet_loss_probability > 0) {
        int random = rand() % 100;
        return random < packet_loss_probability;
    }
    return 0;
}

// Envia uma mensagem usando o protocolo PowerUDP
int send_message(const char *destination, const char *message, int len) {
    struct sockaddr_in dest_addr;
    struct hostent *host;
    PowerUDPHeader header;
    char packet[BUF_SIZE];
    int retry_count = 0;
    int timeout_ms;
    struct timeval start, end, diff;
    
    if (udp_socket == -1) {
        printf("Protocolo não inicializado\n");
        return -1;
    }
    
    // Configurar endereço de destino
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(9002);  // Porta padrão para PowerUDP
    
    if ((host = gethostbyname(destination)) == NULL) {
        perror("Destino inválido");
        return -1;
    }
    
    memcpy(&dest_addr.sin_addr, host->h_addr, host->h_length);
    
    // Copiar configuração atual para thread-safety
    pthread_mutex_lock(&config_mutex);
    ConfigMessage config = current_config;
    pthread_mutex_unlock(&config_mutex);
    
    // Preparar cabeçalho
    header.seq_num = next_seq_num++;
    header.type = 0;  // DATA
    
    // Construir o pacote: cabeçalho + dados
    memcpy(packet, &header, sizeof(header));
    memcpy(packet + sizeof(header), message, len);
    
    // Calcular e adicionar checksum
    header.checksum = calculate_checksum(message, len);
    memcpy(packet, &header, sizeof(header));
    
    // Registrar tempo de início
    gettimeofday(&start, NULL);
    
    // Reset das estatísticas
    last_stats.retransmissions = 0;
    last_stats.delivery_time = 0;
    
    // Loop de envio com retransmissões
    while (retry_count <= config.max_retries) {
        char ack_buffer[BUF_SIZE];
        PowerUDPHeader *ack_header;
        struct sockaddr_in from_addr;
        socklen_t from_len = sizeof(from_addr);
        
        // Simular perda de pacote (para testes)
        if (should_drop_packet()) {
            printf("Simulando perda de pacote (envio)\n");
            retry_count++;
            continue;
        }
        
        // Enviar mensagem
        if (sendto(udp_socket, packet, sizeof(header) + len, 0,
                  (struct sockaddr *)&dest_addr, sizeof(dest_addr)) < 0) {
            perror("Erro ao enviar mensagem");
            return -1;
        }
        
        printf("Mensagem enviada (seq=%u), aguardando ACK...\n", header.seq_num);
        
        // Calcular timeout baseado na configuração
        if (config.enable_backoff) {
            timeout_ms = config.base_timeout * (1 << retry_count);
        } else {
            timeout_ms = config.base_timeout;
        }
        
        // Configurar timeout para recepção
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        
        if (setsockopt(udp_socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
            perror("Erro ao configurar timeout");
            return -1;
        }
        
        // Aguardar ACK
        int received = recvfrom(udp_socket, ack_buffer, BUF_SIZE, 0,
                               (struct sockaddr *)&from_addr, &from_len);
        
        if (received > 0) {
            ack_header = (PowerUDPHeader *)ack_buffer;
            
            // Verificar se é um ACK para esta mensagem
            if (ack_header->type == 1 && ack_header->seq_num == header.seq_num) {
                // ACK recebido com sucesso
                gettimeofday(&end, NULL);
                
                // Calcular tempo de entrega
                timersub(&end, &start, &diff);
                last_stats.delivery_time = diff.tv_sec * 1000 + diff.tv_usec / 1000;
                last_stats.retransmissions = retry_count;
                
                printf("ACK recebido para seq=%u (retransmissões=%d, tempo=%dms)\n",
                      header.seq_num, retry_count, last_stats.delivery_time);
                
                return len;
            } else if (ack_header->type == 2 && ack_header->seq_num == header.seq_num) {
                // NAK recebido, retransmitir imediatamente
                printf("NAK recebido para seq=%u, retransmitindo...\n", header.seq_num);
                retry_count++;
                continue;
            }
        }
        
        // Timeout, retransmitir se habilitado
        if (config.enable_retransmission) {
            printf("Timeout, retransmitindo (%d/%d)...\n", retry_count + 1, config.max_retries + 1);
            retry_count++;
        } else {
            printf("Retransmissão desabilitada, encerrando envio.\n");
            return -1;
        }
    }
    
    // Excedeu número máximo de retransmissões
    printf("Número máximo de retransmissões excedido. Mensagem não entregue.\n");
    return -1;
}

// Recebe uma mensagem usando o protocolo PowerUDP
int receive_message(char *buffer, int bufsize) {
    struct sockaddr_in sender_addr;
    socklen_t sender_len = sizeof(sender_addr);
    char packet[BUF_SIZE];
    PowerUDPHeader *header;
    PowerUDPHeader ack_header;
    static uint32_t expected_seq = 0;
    int data_len;
    
    if (udp_socket == -1) {
        printf("Protocolo não inicializado\n");
        return -1;
    }
    
    // Copiar configuração atual para thread-safety
    pthread_mutex_lock(&config_mutex);
    ConfigMessage config = current_config;
    pthread_mutex_unlock(&config_mutex);
    
    // Configurar timeout para recepção (10 segundos)
    struct timeval tv;
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    
    if (setsockopt(udp_socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("Erro ao configurar timeout");
        return -1;
    }
    
    // Receber mensagem
    int received = recvfrom(udp_socket, packet, BUF_SIZE, 0,
                           (struct sockaddr *)&sender_addr, &sender_len);
    
    if (received <= 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            printf("Timeout na recepção\n");
        } else {
            perror("Erro ao receber mensagem");
        }
        return -1;
    }
    
    // Extrair cabeçalho
    header = (PowerUDPHeader *)packet;
    data_len = received - sizeof(PowerUDPHeader);
    
    // Verificar checksum
    uint16_t received_checksum = header->checksum;
    uint16_t calculated_checksum = calculate_checksum(packet + sizeof(PowerUDPHeader), data_len);
    
    if (received_checksum != calculated_checksum) {
        printf("Checksum inválido, rejeitando mensagem\n");
        
        // Enviar NAK
        ack_header.seq_num = header->seq_num;
        ack_header.type = 2;  // NAK
        ack_header.checksum = 0;
        
        sendto(udp_socket, &ack_header, sizeof(ack_header), 0,
              (struct sockaddr *)&sender_addr, sender_len);
        
        return -1;
    }
    
    // Verificar número de sequência se habilitado
    if (config.enable_sequence && header->seq_num != expected_seq) {
        printf("Sequência errada: recebido=%u, esperado=%u\n", header->seq_num, expected_seq);
        
        // Enviar NAK
        ack_header.seq_num = header->seq_num;
        ack_header.type = 2;  // NAK
        ack_header.checksum = 0;
        
        sendto(udp_socket, &ack_header, sizeof(ack_header), 0,
              (struct sockaddr *)&sender_addr, sender_len);
        
        return -1;
    }
    
    // Enviar ACK
    ack_header.seq_num = header->seq_num;
    ack_header.type = 1;  // ACK
    ack_header.checksum = 0;
    
    sendto(udp_socket, &ack_header, sizeof(ack_header), 0,
          (struct sockaddr *)&sender_addr, sender_len);
    
    // Atualizar próximo número de sequência esperado
    if (config.enable_sequence) {
        expected_seq = header->seq_num + 1;
    }
    
    // Copiar dados para o buffer
    int copy_len = (data_len < bufsize) ? data_len : bufsize - 1;
    memcpy(buffer, packet + sizeof(PowerUDPHeader), copy_len);
    buffer[copy_len] = '\0';
    
    printf("Mensagem recebida (seq=%u): %s\n", header->seq_num, buffer);
    
    return copy_len;
}

// Retorna estatísticas da última mensagem enviada
int get_last_message_stats(int *retransmissions, int *delivery_time) {
    if (retransmissions)
        *retransmissions = last_stats.retransmissions;
    
    if (delivery_time)
        *delivery_time = last_stats.delivery_time;
    
    return 0;
}

// Injeta probabilidade de perda de pacotes para teste
void inject_packet_loss(int probability) {
    if (probability < 0) probability = 0;
    if (probability > 100) probability = 100;
    
    packet_loss_probability = probability;
    printf("Probabilidade de perda de pacotes configurada para %d%%\n", probability);
    
    // Inicializar gerador de números aleatórios
    srand(time(NULL));
}

// Imprime a configuração atual
void print_config() {
    printf("Retransmissão: %s, Backoff: %s, Sequência: %s, Timeout: %dms, Max Retries: %d",
           current_config.enable_retransmission ? "ON" : "OFF",
           current_config.enable_backoff ? "ON" : "OFF",
           current_config.enable_sequence ? "ON" : "OFF",
           current_config.base_timeout,
           current_config.max_retries);
}

// Função principal
int main(int argc, char *argv[]) {
    char buffer[BUF_SIZE];
    char command[20];
    char param[BUF_SIZE];
    
    if (argc != 3) {
        printf("Uso: %s <host_servidor> <porta_servidor>\n", argv[0]);
        exit(-1);
    }
    
    // Inicializar o protocolo
    printf("Inicializando protocolo PowerUDP...\n");
    if (init_protocol(argv[1], atoi(argv[2]), "powerudp_secret_key_2024") < 0) {
        printf("Falha ao inicializar protocolo\n");
        return -1;
    }
    
    printf("\n=== Cliente PowerUDP ===\n");
    printf("Comandos disponíveis:\n");
    printf("  send <host> <mensagem> - Envia mensagem para outro cliente\n");
    printf("  recv - Aguarda recebimento de mensagem\n");
    printf("  config <retrans> <backoff> <seq> <timeout> <retries> - Solicita nova configuração\n");
    printf("  loss <percentagem> - Simula perda de pacotes\n");
    printf("  stats - Mostra estatísticas da última mensagem\n");
    printf("  quit - Encerra o cliente\n");
    
    while (1) {
        printf("\n> ");
        fgets(buffer, sizeof(buffer), stdin);
        buffer[strcspn(buffer, "\n")] = 0;  // Remove quebra de linha
        
        // Processar comando
        if (sscanf(buffer, "%19s", command) != 1)
            continue;
        
        if (strcmp(command, "send") == 0) {
            char dest[64];
            char msg[BUF_SIZE];
            
            if (sscanf(buffer, "send %63s %[^\n]", dest, msg) != 2) {
                printf("Uso: send <host> <mensagem>\n");
                continue;
            }
            
            send_message(dest, msg, strlen(msg));
        }
        else if (strcmp(command, "recv") == 0) {
            char recv_buffer[BUF_SIZE];
            
            printf("Aguardando mensagem...\n");
            if (receive_message(recv_buffer, sizeof(recv_buffer)) > 0) {
                printf("Mensagem recebida: %s\n", recv_buffer);
            } else {
                printf("Falha ao receber mensagem\n");
            }
        }
        else if (strcmp(command, "config") == 0) {
            int retrans, backoff, seq, timeout, retries;
            
            if (sscanf(buffer, "config %d %d %d %d %d", &retrans, &backoff, &seq, &timeout, &retries) != 5) {
                printf("Uso: config <retrans> <backoff> <seq> <timeout> <retries>\n");
                continue;
            }
            
            request_protocol_config(retrans, backoff, seq, timeout, retries);
        }
        else if (strcmp(command, "loss") == 0) {
            int prob;
            
            if (sscanf(buffer, "loss %d", &prob) != 1) {
                printf("Uso: loss <percentagem>\n");
                continue;
            }
            
            inject_packet_loss(prob);
        }
        else if (strcmp(command, "stats") == 0) {
            int retrans, time;
            
            get_last_message_stats(&retrans, &time);
            printf("Estatísticas da última mensagem:\n");
            printf("  Retransmissões: %d\n", retrans);
            printf("  Tempo de entrega: %d ms\n", time);
        }
        else if (strcmp(command, "quit") == 0) {
            printf("Encerrando cliente...\n");
            close_protocol();
            break;
        }
        else {
            printf("Comando desconhecido. Digite help para ver os comandos disponíveis.\n");
        }
    }
    
    return 0;
}
