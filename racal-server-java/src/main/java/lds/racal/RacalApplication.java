package lds.racal;

import lds.racal.config.RacalProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * 非 Web 的加密机仿真服务入口。
 *
 * <p>监听地址、端口、可选报文头、每帧时限和六个主密钥全部由 Spring 配置或环境变量注入，
 * 源码与样例配置中不保存任何主密钥取值。</p>
 */
@SpringBootApplication
@EnableConfigurationProperties(RacalProperties.class)
public class RacalApplication {

    public static void main(String[] args) {
        SpringApplication.run(RacalApplication.class, args);
    }
}
