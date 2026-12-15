# Trafik dinləmə (sniffer) imici: tcpdump + tshark (Wireshark-ın əmr sətri versiyası)
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends tcpdump tshark binutils xxd \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /captures
