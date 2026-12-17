FROM debian:bookworm-slim AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates cmake g++ git libjsoncpp-dev libpq-dev libsodium-dev \
    libssl-dev ninja-build pkg-config uuid-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch v1.9.14 --recurse-submodules --shallow-submodules \
    https://github.com/drogonframework/drogon.git /drogon \
    && cmake -S /drogon -B /drogon-build -G Ninja -DCMAKE_BUILD_TYPE=Release \
       -DBUILD_ORM=OFF -DBUILD_EXAMPLES=OFF -DBUILD_CTL=OFF -DBUILD_TESTING=OFF \
       -DBUILD_YAML_CONFIG=OFF -DBUILD_BROTLI=OFF \
    && cmake --build /drogon-build --parallel 2 \
    && cmake --install /drogon-build

WORKDIR /src
COPY CMakeLists.txt .queries.sql ./
COPY src/ src/
COPY web/ web/
RUN cmake -S . -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && cmake --build /build --parallel 2 \
    && cmake --install /build --prefix /image

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl libjsoncpp25 libpq5 libsodium23 libssl3 libstdc++6 libuuid1 zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /vault /keys
COPY --from=build --chown=10001:10001 /image/ /usr/local/
COPY deploy/serve.sh /usr/local/bin/serve-storage
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/usr/local/bin/serve-storage"]
