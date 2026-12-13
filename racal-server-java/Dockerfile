FROM docker.m.daocloud.io/library/alpine:3.23 AS tzdata
RUN apk add --no-cache tzdata

FROM docker.m.daocloud.io/library/eclipse-temurin:21-jre-alpine

# 仅保留上海时区数据，日志按东八区输出。
COPY --from=tzdata /usr/share/zoneinfo/Asia/Shanghai /usr/share/zoneinfo/Asia/Shanghai
ENV TZ=/usr/share/zoneinfo/Asia/Shanghai

WORKDIR /app
COPY target/racal-server-java-1.0.0-SNAPSHOT.jar /app/racal.jar

USER 10001:10001
EXPOSE 10081/tcp
ENTRYPOINT ["java", "-jar", "/app/racal.jar"]
