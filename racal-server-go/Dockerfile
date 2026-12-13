FROM golang:1.25-alpine AS build

RUN apk add --no-cache tzdata

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -tags timetzdata -trimpath -ldflags="-s -w" \
    -o /out/racal-server-go ./cmd/racal-server-go

FROM alpine:3.23

# 仅保留上海时区数据，日志按东八区输出。
COPY --from=build /usr/share/zoneinfo/Asia/Shanghai /usr/share/zoneinfo/Asia/Shanghai
ENV TZ=/usr/share/zoneinfo/Asia/Shanghai

WORKDIR /app
COPY --from=build /out/racal-server-go /usr/local/bin/racal-server-go
COPY config.json /app/

USER 10001:10001
EXPOSE 10081/tcp
ENTRYPOINT ["/usr/local/bin/racal-server-go"]
