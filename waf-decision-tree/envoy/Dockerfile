FROM envoyproxy/envoy:contrib-v1.28.0
RUN mkdir -p /etc/envoy/wasm /etc/envoy/certs
RUN apt-get update && apt-get install -y curl wget && rm -rf /var/lib/apt/lists/*
COPY envoy.yaml /etc/envoy/envoy.yaml
CMD ["/usr/local/bin/envoy", "-c", "/etc/envoy/envoy.yaml", "-l", "info"]
