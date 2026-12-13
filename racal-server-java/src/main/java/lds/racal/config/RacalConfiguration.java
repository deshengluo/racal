package lds.racal.config;

import lds.boot.netty.MessageLogHandler;
import lds.racal.command.CommandRegistry;
import lds.racal.netty.RacalChannelInitializer;
import lds.racal.netty.RacalServerProcessor;
import lds.racal.protocol.CommandDispatcher;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * 服务装配。TCP 监听器由 LDS {@code Endpoint} 按 {@code netty.server.*} 打开。
 */
@Configuration(proxyBeanMethods = false)
public class RacalConfiguration {

    @Bean
    MasterKeyProvider masterKeyProvider(RacalProperties properties) {
        return new ConfiguredMasterKeyProvider(properties.getMasterKeys());
    }

    @Bean
    KeySource keySource() {
        return new SecureRandomKeySource();
    }

    @Bean
    CommandDispatcher commandDispatcher(RacalProperties properties,
                                        MasterKeyProvider masterKeyProvider,
                                        KeySource keySource) {
        return new CommandDispatcher(
                properties.getHeadLength(),
                CommandRegistry.create(masterKeyProvider, keySource),
                LoggerFactory.getLogger(CommandDispatcher.class));
    }

    @Bean
    RacalServerProcessor racalServerProcessor(CommandDispatcher dispatcher) {
        return new RacalServerProcessor(dispatcher);
    }

    @Bean
    RacalChannelInitializer racalChannelInitializer(RacalServerProcessor processor,
                                                MessageLogHandler messageLogHandler,
                                                RacalProperties properties) {
        return new RacalChannelInitializer(processor, messageLogHandler,
                properties.getFrameTimeout().toNanos(),
                properties.getWriteBufferHighBytes(),
                properties.getMaxConnections());
    }
}
