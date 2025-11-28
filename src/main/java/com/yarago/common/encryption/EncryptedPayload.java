package com.yarago.common.encryption;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Wrapper for encrypted data transmission
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class EncryptedPayload {

    /**
     * Encrypted data (Base64 encoded)
     */
    private String encryptedData;

    /**
     * Session ID or key identifier
     */
    private String keyId;

    /**
     * Signature for verification (optional)
     */
    private String signature;

    /**
     * Timestamp for replay attack prevention
     */
    private Long timestamp;

    /**
     * Service name (for inter-service communication)
     */
    private String serviceName;

    public EncryptedPayload(String encryptedData, String keyId) {
        this.encryptedData = encryptedData;
        this.keyId = keyId;
        this.timestamp = System.currentTimeMillis();
    }
}
