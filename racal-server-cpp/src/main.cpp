#include <exception>
#include <iostream>
#include <memory>

#include "config.h"
#include "error.h"
#include "keys.h"
#include "logging.h"
#include "random_source.h"
#include "server.h"

int main(int argc, char** argv) {
    try {
        const racal::LoadResult loaded = racal::loadConfig(argc, argv);
        if (loaded.action == racal::Action::Help) {
            std::cout << racal::helpText();
            return 0;
        }
        if (loaded.action == racal::Action::Version) {
            std::cout << racal::versionText() << "\n";
            return 0;
        }

        racal::Config config = loaded.config;
        racal::logging::setWorkerId(config.snowflake_worker_id);
        racal::logging::setLevel(racal::logging::parseLevel(config.log_level));
        if (!config.server_enabled) {
            racal::logging::info("TCP listener disabled");
            return 0;
        }

        racal::installSignalHandlers();
        auto keys = std::make_shared<racal::ConfiguredMasterKeyProvider>(config.master_keys);
        auto random = std::make_shared<racal::SecureRandomKeySource>();
        racal::Server server(config, std::move(keys), std::move(random));
        server.bindAndListen();
        server.run();
        return 0;
    } catch (const racal::ConfigError& error) {
        std::cerr << "配置错误: " << error.what() << "\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "服务错误: " << error.what() << "\n";
        return 1;
    }
}
