FROM docker.m.daocloud.io/library/rust:1-alpine3.23 AS build

RUN apk add --no-cache build-base tzdata
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
RUN cargo build --locked --release --bin racal-server-rust

FROM docker.m.daocloud.io/library/alpine:3.23

# 仅保留上海时区数据，日志按东八区输出。
COPY --from=build /usr/share/zoneinfo/Asia/Shanghai /usr/share/zoneinfo/Asia/Shanghai
ENV TZ=/usr/share/zoneinfo/Asia/Shanghai

COPY --from=build /build/target/release/racal-server-rust /usr/local/bin/racal-server-rust

USER 10001:10001
EXPOSE 10081/tcp
ENTRYPOINT ["/usr/local/bin/racal-server-rust"]
