package com.yarago.common.encryption;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import jakarta.annotation.PostConstruct;
import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Central key management service for encryption keys
 * Manages RSA key pairs for services and session AES keys
 */
@Component
public class EncryptionKeyManager {

    private final RSAEncryptionService rsaService;
    private final AESEncryptionService aesService;

    // Master RSA key pair for this service
    private KeyPair serviceKeyPair;

    // Session keys cache (key: sessionId, value: AES key)
    private final Map<String, SecretKey> sessionKeys = new ConcurrentHashMap<>();

    // Service public keys cache (key: serviceName, value: public key)
    private final Map<String, PublicKey> servicePublicKeys = new ConcurrentHashMap<>();

    @Value("${encryption.master.key:#{null}}")
    private String masterKeyString;

    public EncryptionKeyManager(RSAEncryptionService rsaService, AESEncryptionService aesService) {
        this.rsaService = rsaService;
        this.aesService = aesService;
    }

    @PostConstruct
    public void init() throws Exception {
        // Generate or load service RSA key pair
        this.serviceKeyPair = rsaService.generateKeyPair();
        System.out.println("Encryption Key Manager initialized");
        System.out.println("Service Public Key: " + rsaService.publicKeyToString(serviceKeyPair.getPublic()));
    }

    /**
     * Get this service's public key
     */
    public PublicKey getServicePublicKey() {
        return serviceKeyPair.getPublic();
    }

    /**
     * Get this service's private key
     */
    public PrivateKey getServicePrivateKey() {
        return serviceKeyPair.getPrivate();
    }

    /**
     * Get public key as string for sharing
     */
    public String getServicePublicKeyString() {
        return rsaService.publicKeyToString(serviceKeyPair.getPublic());
    }

    /**
     * Register another service's public key
     */
    public void registerServicePublicKey(String serviceName, String publicKeyString) throws Exception {
        PublicKey publicKey = rsaService.stringToPublicKey(publicKeyString);
        servicePublicKeys.put(serviceName, publicKey);
    }

    /**
     * Get another service's public key
     */
    public PublicKey getServicePublicKey(String serviceName) {
        return servicePublicKeys.get(serviceName);
    }

    /**
     * Create new session key for a client
     */
    public SecretKey createSessionKey(String sessionId) throws Exception {
        SecretKey key = aesService.generateKey();
        sessionKeys.put(sessionId, key);
        return key;
    }

    /**
     * Get session key
     */
    public SecretKey getSessionKey(String sessionId) {
        return sessionKeys.get(sessionId);
    }

    /**
     * Remove session key
     */
    public void removeSessionKey(String sessionId) {
        sessionKeys.remove(sessionId);
    }

    /**
     * Store pre-shared session key
     */
    public void storeSessionKey(String sessionId, SecretKey key) {
        sessionKeys.put(sessionId, key);
    }

    /**
     * Get or create session key
     */
    public SecretKey getOrCreateSessionKey(String sessionId) throws Exception {
        return sessionKeys.computeIfAbsent(sessionId, id -> {
            try {
                return aesService.generateKey();
            } catch (Exception e) {
                throw new RuntimeException("Failed to create session key", e);
            }
        });
    }

    /**
     * Get master encryption key (for database encryption)
     * In production, this should be loaded from a secure key management service
     */
    public SecretKey getMasterKey() throws Exception {
        if (masterKeyString != null && !masterKeyString.isEmpty()) {
            return aesService.stringToKey(masterKeyString);
        }
        // Generate new master key if not configured (dev only)
        return aesService.generateKey();
    }
}
