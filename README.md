# Network Packet Engine & Scanner (Educational PoC)

This repository contains C-based networking tools designed for **educational purposes, network protocol research, and authorized penetration testing only**.

## 🛠️ System Requirements
*   **OS:** Linux (Ubuntu, Debian, CentOS, etc.)
*   **Compiler:** `gcc`
*   **Privileges:** Root or `sudo` access is required (specifically for `synack` due to raw socket usage).

## 📥 Installation & Compilation
1. Clone the repository and navigate into the directory:
   ```bash
   git clone https://github.com/Quanhihi/tcpamp.git
   cd tcpamp

# Compile the port scanner
`gcc -O3 -pthread -o scan scan.c`

# Compile the SYN-ACK packet engine
`gcc -O3 -pthread -o synack synack.c`
