# Compile the port scanner
`gcc -O3 -pthread -o scan scan.c`

# Compile the SYN-ACK packet engine
`gcc -O3 -pthread -o synack synack.c`
