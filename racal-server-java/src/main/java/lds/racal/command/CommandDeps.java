package lds.racal.command;

import lds.racal.config.KeySource;
import lds.racal.config.MasterKeyProvider;

/**
 * 指令所需的外部能力：主密钥查找与新密钥生成。
 */
public record CommandDeps(MasterKeyProvider keys, KeySource random) {
}
