#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <signal.h>

#define SERVER_PORT 9000
#define MULTICAST_PORT 9001
#define BUF_SIZE 1024
#define MAX_CLIENTS 100
#define MULTICAST_ADDR "224.0.0.1"
#define PSK "powerudp_secret_key_2024" // Chave pré-definida para autenticação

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

// Estrutura para armazenar os clientes registrados
typedef struct {
    int active;
    char ip[INET_ADDRSTRLEN];
    int port;
} ClientInfo;

// Variáveis globais
ClientInfo clients[MAX_CLIENTS];
int client_counter = 0;
ConfigMessage current_config = {1, 1, 1, 100, 3}; // Configuração padrão inicial

// Função para tratar sinais
void sigchld_handler(int s) {
    // Limpeza de processos filhos zombies
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

// Função para enviar configuração por multicast para todos os clientes
void send_multicast_config() {
    int sockfd;
    struct sockaddr_in multicast_addr;
    
    // Criar socket para multicast
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Erro ao criar socket multicast");
        return;
    }
    
    // Configurar endereço multicast
    memset(&multicast_addr, 0, sizeof(multicast_addr));
    multicast_addr.sin_family = AF_INET;
    multicast_addr.sin_addr.s_addr = inet_addr(MULTICAST_ADDR);
    multicast_addr.sin_port = htons(MULTICAST_PORT);
    
    // Configurar enable para pacotes multicast
    int enable = 5;
    if (setsockopt(sockfd, IPPROTO_IP, IP_MULTICAST_TTL, &enable, sizeof(enable)) < 0) {
        perror("Erro ao definir enable multicast");
        close(sockfd);
        return;
    }
    
    // Enviar a configuração atual
    if (sendto(sockfd, &current_config, sizeof(ConfigMessage), 0, 
               (struct sockaddr *)&multicast_addr, sizeof(multicast_addr)) < 0) {
        perror("Erro ao enviar configuração multicast");
    } else {
        printf("Configuração enviada por multicast: retrans=%d, backoff=%d, seq=%d, timeout=%d, retries=%d\n",
               current_config.enable_retransmission,
               current_config.enable_backoff,
               current_config.enable_sequence,
               current_config.base_timeout,
               current_config.max_retries);
    }
    
    close(sockfd);
}

// Função para processar um cliente
void process_client(int client_fd, struct sockaddr_in client_addr, int client_id) {
    char buffer[BUF_SIZE];
    char client_ip[INET_ADDRSTRLEN];
    
    // Converter o IP binário para string e armazenar a porta do cliente
    inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, INET_ADDRSTRLEN);
    int client_port = ntohs(client_addr.sin_port);

    printf("Cliente %d conectado (IP: %s, Porta: %d)\n", client_id, client_ip, client_port);

    // Enviar mensagem de boas-vindas ao cliente
    strcpy(buffer, "Bem-vindo ao servidor PowerUDP. Por favor, registre-se.\n");
    write(client_fd, buffer, strlen(buffer));

    // Esperar pelo registro do cliente
    RegisterMessage reg_msg;
    int n = read(client_fd, &reg_msg, sizeof(RegisterMessage));
    
    if (n <= 0) {
        printf("Cliente %d desconectado durante o registro.\n", client_id);
        close(client_fd);
        return;
    }
    
    // Verificar a chave PSK
    if (strcmp(reg_msg.psk, PSK) != 0) {
        strcpy(buffer, "Falha na autenticação: chave PSK inválida.\n");
        write(client_fd, buffer, strlen(buffer));
        printf("Cliente %d falhou na autenticação.\n", client_id);
        close(client_fd);
        return;
    }
    
    // Registro bem-sucedido
    strcpy(buffer, "Registro bem-sucedido. Configuração inicial enviada.\n");
    write(client_fd, buffer, strlen(buffer));
    
    // Armazenar informações do cliente
    int idx = -1;
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (!clients[i].active) {
            idx = i;
            break;
        }
    }
    
    if (idx >= 0) {
        clients[idx].active = 1;
        strcpy(clients[idx].ip, client_ip);
        clients[idx].port = client_port;
        
        // Enviar a configuração atual para o cliente que acabou de se registrar
        write(client_fd, &current_config, sizeof(ConfigMessage));
    }
    
    // Loop principal para processar solicitações do cliente
    while (1) {
        ConfigMessage config_request;
        memset(&config_request, 0, sizeof(ConfigMessage));
        
        n = read(client_fd, &config_request, sizeof(ConfigMessage));
        
        if (n <= 0) {
            printf("Cliente %d desconectado.\n", client_id);
            // Marcar cliente como inativo
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (clients[i].active && strcmp(clients[i].ip, client_ip) == 0 && clients[i].port == client_port) {
                    clients[i].active = 0;
                    break;
                }
            }
            close(client_fd);
            return;
        }
        
        // Atualizar a configuração atual
        current_config = config_request;
        
        // Informar ao cliente que a configuração foi atualizada
        strcpy(buffer, "Configuração atualizada com sucesso. Enviando para todos os clientes via multicast.\n");
        write(client_fd, buffer, strlen(buffer));
        
        printf("Nova configuração solicitada pelo cliente %d: retrans=%d, backoff=%d, seq=%d, timeout=%d, retries=%d\n",
               client_id,
               current_config.enable_retransmission,
               current_config.enable_backoff,
               current_config.enable_sequence,
               current_config.base_timeout,
               current_config.max_retries);
        
        // Enviar a nova configuração por multicast para todos os clientes
        send_multicast_config();
    }
}

// Função para tratar erros
void erro(char *msg) {
    perror(msg);
    exit(-1);
}

int main() {
    int fd, client;
    struct sockaddr_in addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    
    // Inicializar array de clientes
    for (int i = 0; i < MAX_CLIENTS; i++) {
        clients[i].active = 0;
    }
    
    // Configurar tratamento de sinais para processos filhos
    struct sigaction sa;
    sa.sa_handler = sigchld_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGCHLD, &sa, NULL) == -1) {
        erro("Erro ao configurar tratamento de sinais");
    }

    // Configurar socket TCP para comunicação com clientes
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(SERVER_PORT);

    if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
        erro("Erro ao criar socket");

    // Permitir reutilização do endereço
    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0)
        erro("Erro ao configurar socket para reutilização de endereço");

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        erro("Erro ao realizar bind");

    if (listen(fd, 5) < 0)
        erro("Erro ao colocar em escuta");

    printf("Servidor PowerUDP rodando na porta %d...\n", SERVER_PORT);
    printf("Endereço multicast: %s, porta: %d\n", MULTICAST_ADDR, MULTICAST_PORT);
    printf("Configuração inicial: retrans=%d, backoff=%d, seq=%d, timeout=%d, retries=%d\n",
           current_config.enable_retransmission,
           current_config.enable_backoff,
           current_config.enable_sequence,
           current_config.base_timeout,
           current_config.max_retries);

    while (1) {
        client = accept(fd, (struct sockaddr *)&client_addr, &client_len);
        if (client > 0) {
            client_counter++; // Numeramos cada cliente que se conecta
            if (fork() == 0) {
                close(fd);
                process_client(client, client_addr, client_counter);
                exit(0);
            }
            close(client);
        }
    }

    return 0;
}
