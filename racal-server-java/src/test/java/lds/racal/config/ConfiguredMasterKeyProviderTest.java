package lds.racal.config;

import lds.racal.TestSupport;
import lds.racal.protocol.CommandException;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ConfiguredMasterKeyProviderTest {

    @Test
    void loadsSixValidatedKeysAndReturnsCopies() {
        ConfiguredMasterKeyProvider provider = new ConfiguredMasterKeyProvider(TestSupport.SYNTHETIC_KEYS);
        byte[] key = provider.keyByType("000");
        assertArrayEquals(TestSupport.hex(TestSupport.SYNTHETIC_KEYS.get("000")), key);
        assertArrayEquals(TestSupport.hex(TestSupport.SYNTHETIC_KEYS.get("002")), provider.keyByType("002"));

        byte[] copy = provider.keyByType("000");
        assertNotSame(key, copy);
        key[0] ^= 0x7F;
        assertArrayEquals(TestSupport.hex(TestSupport.SYNTHETIC_KEYS.get("000")), provider.keyByType("000"));

        assertThrows(CommandException.class, () -> provider.keyByType("00B"));
    }

    @Test
    void rejectsMissingShortAndNonHexKeys() {
        assertThrows(IllegalStateException.class,
                () -> new ConfiguredMasterKeyProvider(Map.of()));

        Map<String, String> shortKey = new LinkedHashMap<>(TestSupport.SYNTHETIC_KEYS);
        shortKey.put("000", "0011");
        assertThrows(IllegalStateException.class, () -> new ConfiguredMasterKeyProvider(shortKey));

        Map<String, String> nonHex = new LinkedHashMap<>(TestSupport.SYNTHETIC_KEYS);
        nonHex.put("001", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
        assertThrows(IllegalStateException.class, () -> new ConfiguredMasterKeyProvider(nonHex));
    }
}
