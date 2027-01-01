# Mininet with Stratum's BMv2 switch, plus the tools the hosts in topo.py use.
FROM opennetworking/mn-stratum@sha256:352323780adf642664895689b7d2350f2e0be24780420c84bb5aa437d7ac9315

# Debian 10 has moved to the archive.
RUN printf '%s\n' \
      'deb http://archive.debian.org/debian buster main' \
      'deb http://archive.debian.org/debian-security buster/updates main' > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends bridge-utils curl iperf3 \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["python3", "/mininet/topo.py"]
