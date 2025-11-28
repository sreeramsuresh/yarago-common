package com.yarago.common.encryption;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import javax.crypto.SecretKey;

/**
 * High-level service for encrypting/decrypting domain objects
 */
@Service
public class DataEncryptionService {

    private final AESEncryptionService aesService;
    private final RSAEncryptionService rsaService;
    private final EncryptionKeyManager keyManager;
    private final ObjectMapper objectMapper;

    public DataEncryptionService(AESEncryptionService aesService,
                                RSAEncryptionService rsaService,
                                EncryptionKeyManager keyManager,
                                ObjectMapper objectMapper) {
        this.aesService = aesService;
        this.rsaService = rsaService;
        this.keyManager = keyManager;
        this.objectMapper = objectMapper;
    }

    /**
     * Encrypt an object to JSON and then encrypt with AES
     */
    public <T> EncryptedPayload encryptObject(T object, SecretKey key, String keyId) throws Exception {
        String json = objectMapper.writeValueAsString(object);
        String encrypted = aesService.encrypt(json, key);
        return new EncryptedPayload(encrypted, keyId);
    }

    /**
     * Decrypt encrypted payload and deserialize to object
     */
    public <T> T decryptObject(EncryptedPayload payload, SecretKey key, Class<T> clazz) throws Exception {
        String json = aesService.decrypt(payload.getEncryptedData(), key);
        return objectMapper.readValue(json, clazz);
    }

    /**
     * Encrypt a string field
     */
    public String encryptField(String value, SecretKey key) throws Exception {
        if (value == null) return null;
        return aesService.encrypt(value, key);
    }

    /**
     * Decrypt a string field
     */
    public String decryptField(String encryptedValue, SecretKey key) throws Exception {
        if (encryptedValue == null) return null;
        return aesService.decrypt(encryptedValue, key);
    }

    /**
     * Validate encrypted payload timestamp (prevent replay attacks)
     */
    public boolean isValidTimestamp(Long timestamp, long maxAgeMillis) {
        if (timestamp == null) return false;
        long now = System.currentTimeMillis();
        long age = now - timestamp;
        return age >= 0 && age <= maxAgeMillis;
    }

    /**
     * Encrypt a string using master key
     */
    public String encrypt(String value) throws Exception {
        if (value == null) return null;
        SecretKey masterKey = keyManager.getMasterKey();
        return aesService.encrypt(value, masterKey);
    }

    /**
     * Decrypt a string using master key
     */
    public String decrypt(String encryptedValue) throws Exception {
        if (encryptedValue == null) return null;
        SecretKey masterKey = keyManager.getMasterKey();
        return aesService.decrypt(encryptedValue, masterKey);
    }
}
