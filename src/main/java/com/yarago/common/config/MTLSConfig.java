package com.yarago.common.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

import javax.net.ssl.*;
import java.io.FileInputStream;
import java.security.KeyStore;

/**
 * mTLS (mutual TLS) configuration for secure service-to-service communication
 */
@Configuration
public class MTLSConfig {

    @Value("${mtls.enabled:false}")
    private boolean mtlsEnabled;

    @Value("${mtls.keystore.path:#{null}}")
    private String keystorePath;

    @Value("${mtls.keystore.password:#{null}}")
    private String keystorePassword;

    @Value("${mtls.truststore.path:#{null}}")
    private String truststorePath;

    @Value("${mtls.truststore.password:#{null}}")
    private String truststorePassword;

    @Bean
    public RestTemplate secureRestTemplate() throws Exception {
        RestTemplate restTemplate = new RestTemplate();

        if (mtlsEnabled && keystorePath != null && truststorePath != null) {
            SSLContext sslContext = createSSLContext();
            HttpsURLConnection.setDefaultSSLSocketFactory(sslContext.getSocketFactory());

            ClientHttpRequestFactory requestFactory = createSecureRequestFactory(sslContext);
            restTemplate.setRequestFactory(requestFactory);
        }

        return restTemplate;
    }

    private SSLContext createSSLContext() throws Exception {
        // Load keystore (client certificate)
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream keystoreInput = new FileInputStream(keystorePath)) {
            keyStore.load(keystoreInput, keystorePassword.toCharArray());
        }

        // Load truststore (trusted CA certificates)
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream truststoreInput = new FileInputStream(truststorePath)) {
            trustStore.load(truststoreInput, truststorePassword.toCharArray());
        }

        // Initialize KeyManager
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, keystorePassword.toCharArray());

        // Initialize TrustManager
        TrustManagerFactory trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);

        // Create SSLContext
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(keyManagerFactory.getKeyManagers(), trustManagerFactory.getTrustManagers(), null);

        return sslContext;
    }

    private ClientHttpRequestFactory createSecureRequestFactory(SSLContext sslContext) {
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(java.net.HttpURLConnection connection, String httpMethod) throws java.io.IOException {
                if (connection instanceof HttpsURLConnection) {
                    ((HttpsURLConnection) connection).setSSLSocketFactory(sslContext.getSocketFactory());
                }
                super.prepareConnection(connection, httpMethod);
            }
        };

        requestFactory.setConnectTimeout(5000);
        requestFactory.setReadTimeout(10000);

        return requestFactory;
    }
}
