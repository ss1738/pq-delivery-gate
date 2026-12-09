# Offline build of the gate: nginx 1.29 + HAProxy 3.2 + the gate in one image.
# Building needs the network once. Running does not: docker run --network=none.
FROM haproxy:3.2 AS haproxy
FROM nginx:1.29
COPY --from=haproxy /usr/local/sbin/haproxy /usr/local/sbin/haproxy
COPY --from=haproxy /usr/local/etc/haproxy/errors /usr/local/etc/haproxy/errors
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 tcpdump liblua5.4-0 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /usr/local/etc/haproxy /var/lib/haproxy /run/haproxy /etc/haproxy \
 && ln -s /usr/local/etc/haproxy/errors /etc/haproxy/errors \
 && groupadd --system --gid 99 haproxy \
 && useradd --system --uid 99 --gid haproxy --no-create-home haproxy
COPY gate.py pcap.py tls.py replay.py /app/
COPY clients /app/clients
COPY scenarios /app/scenarios
ENV PQG_LOCAL=1 PQG_RESULTS=/work/results PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
ENTRYPOINT ["python3", "/app/gate.py"]
