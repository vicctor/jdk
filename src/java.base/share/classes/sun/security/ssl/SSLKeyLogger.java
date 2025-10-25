/*
 * Copyright (c) 2025, Oracle and/or its affiliates. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.  Oracle designates this
 * particular file as subject to the "Classpath" exception as provided
 * by Oracle in the LICENSE file that accompanied this code.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * Please contact Oracle, 500 Oracle Parkway, Redwood Shores, CA 94065 USA
 * or visit www.oracle.com if you need additional information or have any
 * questions.
 */

package sun.security.ssl;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.HexFormat;
import javax.crypto.SecretKey;

/**
 * SSL Key Logger for logging session keys in SSLKEYLOGFILE format.
 * This enables protocol analysis tools like Wireshark to decrypt TLS/QUIC traffic.
 * 
 * The logger is enabled by setting the system property javax.net.ssl.keylog 
 * to a file path where the keys should be written.
 */
final class SSLKeyLogger {
    private static final boolean isKeyLogEnabled;
    private static final String keyLogFile;
    
    static {
        String keyLogProperty = System.getProperty("javax.net.ssl.keylog");
        
        if (keyLogProperty != null && !keyLogProperty.trim().isEmpty()) {
            isKeyLogEnabled = true;
            keyLogFile = keyLogProperty.trim();
        } else {
            isKeyLogEnabled = false;
            keyLogFile = null;
        }
    }
    
    /**
     * Returns true if key logging is enabled via the javax.net.ssl.keylog system property.
     */
    static boolean isEnabled() {
        return isKeyLogEnabled;
    }
    
    /**
     * Logs TLS 1.3 client and server application traffic secrets in modern SSLKEYLOGFILE format.
     * This method is called when 1-RTT keys are derived for QUIC connections.
     * Format: <SECRET_TYPE> <CLIENT_RANDOM> <SECRET>
     * 
     * @param clientRandom the 32-byte client random from ClientHello
     * @param clientSecret the client application traffic secret
     * @param serverSecret the server application traffic secret
     */
    static void logQuicTrafficSecrets(byte[] clientRandom, 
                                      SecretKey clientSecret, 
                                      SecretKey serverSecret) {
        if (!isKeyLogEnabled || clientRandom == null) {
            return;
        }
        
        HexFormat hex = HexFormat.of().withLowerCase();
        String clientRandomHex = hex.formatHex(clientRandom);
        
        StringBuilder logEntry = new StringBuilder();
        
        if (clientSecret != null) {
            String clientSecretHex = hex.formatHex(clientSecret.getEncoded());
            logEntry.append("CLIENT_TRAFFIC_SECRET_0 ").append(clientRandomHex)
                   .append(" ").append(clientSecretHex)
                   .append(System.lineSeparator());
        }
        
        if (serverSecret != null) {
            String serverSecretHex = hex.formatHex(serverSecret.getEncoded());
            logEntry.append("SERVER_TRAFFIC_SECRET_0 ").append(clientRandomHex)
                   .append(" ").append(serverSecretHex)
                   .append(System.lineSeparator());
        }
        
        if (logEntry.length() > 0) {
            writeToKeyLogFile(logEntry.toString());
        }
    }
    
    /**
     * Logs TLS 1.3 exporter master secret in modern SSLKEYLOGFILE format.
     * Format: EXPORTER_SECRET <CLIENT_RANDOM> <SECRET>
     * 
     * @param clientRandom the 32-byte client random from ClientHello
     * @param exporterSecret the exporter master secret
     */
    static void logQuicExporterSecret(byte[] clientRandom, SecretKey exporterSecret) {
        if (!isKeyLogEnabled || clientRandom == null || exporterSecret == null) {
            return;
        }
        
        HexFormat hex = HexFormat.of().withLowerCase();
        String clientRandomHex = hex.formatHex(clientRandom);
        String exporterSecretHex = hex.formatHex(exporterSecret.getEncoded());
        
        String logEntry = "EXPORTER_SECRET " + clientRandomHex + " " + exporterSecretHex + System.lineSeparator();
        writeToKeyLogFile(logEntry);
    }
    
    /**
     * Logs TLS 1.3 handshake traffic secrets in modern SSLKEYLOGFILE format.
     * Format: <SECRET_TYPE> <CLIENT_RANDOM> <SECRET>
     * 
     * @param clientRandom the 32-byte client random from ClientHello
     * @param clientHandshakeSecret the client handshake traffic secret
     * @param serverHandshakeSecret the server handshake traffic secret
     */
    static void logQuicHandshakeSecrets(byte[] clientRandom,
                                        SecretKey clientHandshakeSecret,
                                        SecretKey serverHandshakeSecret) {
        if (!isKeyLogEnabled || clientRandom == null) {
            return;
        }
        
        HexFormat hex = HexFormat.of().withLowerCase();
        String clientRandomHex = hex.formatHex(clientRandom);
        
        StringBuilder logEntry = new StringBuilder();
        
        if (clientHandshakeSecret != null) {
            String clientSecretHex = hex.formatHex(clientHandshakeSecret.getEncoded());
            logEntry.append("CLIENT_HANDSHAKE_TRAFFIC_SECRET ").append(clientRandomHex)
                   .append(" ").append(clientSecretHex)
                   .append(System.lineSeparator());
        }
        
        if (serverHandshakeSecret != null) {
            String serverSecretHex = hex.formatHex(serverHandshakeSecret.getEncoded());
            logEntry.append("SERVER_HANDSHAKE_TRAFFIC_SECRET ").append(clientRandomHex)
                   .append(" ").append(serverSecretHex)
                   .append(System.lineSeparator());
        }
        
        if (logEntry.length() > 0) {
            writeToKeyLogFile(logEntry.toString());
        }
    }
    
    private static synchronized void writeToKeyLogFile(String logEntry) {
        try {
            Files.write(Paths.get(keyLogFile), 
                       logEntry.getBytes(), 
                       StandardOpenOption.CREATE, 
                       StandardOpenOption.APPEND);
        } catch (IOException e) {
            // Silently fail - key logging is optional and shouldn't break the connection
            if (SSLLogger.isOn && SSLLogger.isOn("ssl")) {
                SSLLogger.warning("Failed to write to SSL key log file: " + e.getMessage());
            }
        }
    }
}