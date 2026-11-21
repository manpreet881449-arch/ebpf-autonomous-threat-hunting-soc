FROM ubuntu:22.04
RUN apt-get update && apt-get install -y python3 python3-pip nftables procps iproute2 curl lsof \
    && pip3 install flask psutil && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/soar
COPY . /opt/soar/
RUN sed -i 's/\r$//' /opt/soar/*.sh && chmod +x /opt/soar/*.sh
ENTRYPOINT ["/opt/soar/entrypoint.sh"]