# Zeek with Flow::Meter and nothing else, built from this repository.
#
#   podman build -t flowmeter:0.3.1 .          (or docker build)
#   podman run -i --rm --userns=keep-id --user "$(id -u):$(id -g)" \
#     --network=none --cap-drop=all --security-opt=no-new-privileges --read-only \
#     -v "$PWD":/o:z flowmeter:0.3.1 -r - Flow::Meter < trace.pcap
#   (see the README: each option takes away something Zeek does not need)
#
# The base is the Zeek project's own image, pinned by digest, so a build names
# exactly the Zeek it ran on. Override BASE for another release.
ARG BASE=docker.io/zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366

FROM ${BASE} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake g++ make libpcap-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
COPY . /src
WORKDIR /src
RUN ./configure && make -j"$(nproc)" && make -C build install

FROM ${BASE}
COPY --from=build /usr/local/zeek/lib/zeek/plugins/Flow_Meter /usr/local/zeek/lib/zeek/plugins/Flow_Meter
RUN zeek -N Flow::Meter
WORKDIR /o
ENTRYPOINT ["zeek"]
