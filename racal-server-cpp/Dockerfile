FROM docker.m.daocloud.io/library/alpine:3.23 AS build

RUN apk add --no-cache build-base cmake tzdata
WORKDIR /build
COPY CMakeLists.txt ./
COPY src/ ./src/
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && cmake --build build --target racal-server-cpp -j"$(nproc)"

FROM docker.m.daocloud.io/library/alpine:3.23

RUN apk add --no-cache libstdc++ netcat-openbsd
# 仅保留上海时区数据，日志按东八区输出。
COPY --from=build /usr/share/zoneinfo/Asia/Shanghai /usr/share/zoneinfo/Asia/Shanghai
ENV TZ=/usr/share/zoneinfo/Asia/Shanghai

COPY --from=build /build/build/racal-server-cpp /usr/local/bin/racal-server-cpp

USER 10001:10001
EXPOSE 10081/tcp
ENTRYPOINT ["/usr/local/bin/racal-server-cpp"]
