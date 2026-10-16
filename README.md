# xdp-dns-loadgen

Gerador de carga DNS de alta performance usando **XDP + AF_XDP**, projetado para saturar links 10GbE sem gargalar a CPU do cliente.

## Motivação

O `dnsperf` é limitado pelo CPU do cliente ao processar sockets UDP tradicionais. Esta ferramenta:
- **TX**: usa `bpf_prog_test_run_opts` para injetar pacotes no kernel sem context-switch por pacote
- **RX**: usa AF_XDP (zero-copy) para receber respostas DNS sem passar pelo stack TCP/IP

## Arquitetura

```
  User-space                          Kernel / NIC
  ──────────                          ─────────────
  tx_thread                           dns_mutator (XDP)
    └─ bpf_prog_test_run ──────────►  randomize(sport, txid)
       repeat=500_000                 └─ XDP_TX ──────────► fio (10GbE)
                                                                │
  rx_thread                                                     ▼ DNS responses
    └─ AF_XDP ring ◄──── dns_receiver (XDP) ◄──── enp1s0f0 RX │
         └─ conta respostas                         src_port==53

  stats_thread  ──► print a cada 1s (formato dnsperf)
```

## Requisitos

- Linux kernel 5.10+ com XDP, AF_XDP e BPF_PROG_TEST_RUN
- `clang-15`, `bpftool`, `libbpf` (compilada localmente)
- `gcc`, `libelf-dev`, `zlib1g-dev`
- Root / CAP_NET_ADMIN para `bpf_xdp_attach` e AF_XDP

## Compilação

```bash
make
```

## Uso

```bash
# Teste rápido — 30 segundos, taxa ilimitada
sudo ./bin/loadgen --interface enp1s0f0 --server 192.168.0.1 --domain example.com --duration 30

# Taxa limitada a 100k q/s por 60s
sudo ./bin/loadgen -i enp1s0f0 -s 192.168.0.1 -r 100000 -d 60

# Parâmetros completos
sudo ./bin/loadgen \
    --interface enp1s0f0 \   # interface de rede
    --server    192.168.0.1 \# IP do servidor DNS
    --duration  60 \         # duração em segundos
    --rate      0 \          # 0 = ilimitado
    --domain    example.com \# domínio a consultar
    --repeat    500000 \     # pacotes por chamada bpf_test_run
    --queue     0 \          # fila XDP/AF-XDP
    --dst-mac   aa:bb:cc:dd:ee:ff  # MAC do servidor (auto se omitido)
```

## Saída (compatível com dnsperf)

```
[1 s] Queries sent: 1234567, Queries completed: 1230000, Queries lost: 4567 (0.37%)
  QPS Atual (TX): 1234567 q/s  |  RX: 1230000 q/s
  [Latencia] mean: 0.082 ms, min: 0.041 ms, max: 1.234 ms, stdev: 0.023 ms
  [Latencia] p50: 0.078 ms, p90: 0.110 ms, p95: 0.130 ms, p99: 0.200 ms, p99.9: 0.450 ms

Statistics:

  Queries sent:      73000000
  Queries completed: 72780000 (99.70%)
  Queries lost:      220000 (0.30%)

  Response latency (all times in milliseconds):
    Average:  0.082
    Min:      0.041
    Max:      1.234
    Std Dev:  0.023

    50th percentile: 0.078
    90th percentile: 0.110
    95th percentile: 0.130
    99th percentile: 0.200
  99.9th percentile: 0.450

  DNS Query Throughput: 1216667 qps
```

## Programas BPF

| Programa       | Tipo | Descrição |
|----------------|------|-----------|
| `dns_mutator`  | XDP  | Invocado via `bpf_prog_test_run`. Randomiza UDP src-port e DNS TxID, atualiza checksum incrementalmente, retorna `XDP_TX`. |
| `dns_receiver` | XDP  | Anexado à NIC física. Redireciona respostas DNS (src-port 53) para o AF_XDP ring via `bpf_redirect_map`. |

## Mapas BPF

| Mapa         | Tipo             | Uso |
|--------------|------------------|-----|
| `xsk_map`    | XSKMAP           | Mapeamento fila → AF_XDP socket para `dns_receiver` |
| `stats_map`  | PERCPU_ARRAY     | Contadores: TX sent, RX received, dropped, TX fail |

## Medição de Latência

Um timestamp de 64 bits (CLOCK_MONOTONIC_RAW, nanossegundos) é embutido no payload da query DNS após o QNAME+QTYPE+QCLASS. Resolvers que ecoam o payload (incluindo o `mock_dns_server` do AtesN-DS) retornam o timestamp na resposta, permitindo calcular RTT por pacote sem rastreamento de estado por TxID.

## Diferenças em relação ao dnsperf

| Aspecto | dnsperf | xdp-dns-loadgen |
|---------|---------|-----------------|
| TX path | socket UDP | `bpf_prog_test_run` (in-kernel) |
| RX path | socket UDP | AF_XDP zero-copy |
| CPU TX | alto (context-switch/pkt) | mínimo (bulk in-kernel) |
| Rastreio por TxID | sim | não (timestamp no payload) |
| Arquivo de queries | sim | não (gera aleatoriamente) |
