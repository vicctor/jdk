/*
 * Copyright (c) 2025, Oracle and/or its affiliates. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.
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

/*
 * @test
 * @summary Test SSL key logging for QUIC connections
 * @library /test/lib
 * @modules java.base/sun.security.ssl
 * @run testng/othervm -Djavax.net.ssl.keylog=/tmp/test_keylog.txt QuicSSLKeyLoggerTest
 */

import org.testng.annotations.Test;
import org.testng.annotations.BeforeTest;
import org.testng.annotations.AfterTest;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import sun.security.ssl.SSLKeyLogger;

public class QuicSSLKeyLoggerTest {

    private Path keyLogFile;
    private final byte[] testClientRandom = new byte[32];
    private final byte[] testSecret = new byte[32];

    @BeforeTest
    public void setUp() throws Exception {
        keyLogFile = Paths.get("/tmp/test_keylog.txt");
        // Clean up any existing file
        Files.deleteIfExists(keyLogFile);
        
        // Initialize test data
        for (int i = 0; i < 32; i++) {
            testClientRandom[i] = (byte) i;
            testSecret[i] = (byte) (32 - i);
        }
    }

    @AfterTest
    public void tearDown() throws Exception {
        // Clean up the test file
        Files.deleteIfExists(keyLogFile);
    }

    @Test
    public void testKeyLoggerEnabled() {
        // The key logger should be enabled since we set the system property
        assert SSLKeyLogger.isEnabled() : "SSL Key Logger should be enabled";
    }

    @Test
    public void testTrafficSecretsLogging() throws Exception {
        SecretKey clientSecret = new SecretKeySpec(testSecret, "AES");
        SecretKey serverSecret = new SecretKeySpec(testSecret, "AES");

        // Log the traffic secrets
        SSLKeyLogger.logQuicTrafficSecrets(testClientRandom, clientSecret, serverSecret);

        // Verify the file was created and contains the expected entries
        assert Files.exists(keyLogFile) : "Key log file should exist";
        
        List<String> lines = Files.readAllLines(keyLogFile);
        assert lines.size() >= 2 : "Should have at least 2 lines for client and server secrets";
        
        // Verify format of first line (CLIENT_TRAFFIC_SECRET_0)
        String clientLine = lines.stream()
            .filter(line -> line.contains("CLIENT_TRAFFIC_SECRET_0"))
            .findFirst()
            .orElse("");
        assert !clientLine.isEmpty() : "Should contain CLIENT_TRAFFIC_SECRET_0 line";
        assert clientLine.startsWith("CLIENT_RANDOM") : "Line should start with CLIENT_RANDOM";
        
        // Verify format of second line (SERVER_TRAFFIC_SECRET_0)
        String serverLine = lines.stream()
            .filter(line -> line.contains("SERVER_TRAFFIC_SECRET_0"))
            .findFirst()
            .orElse("");
        assert !serverLine.isEmpty() : "Should contain SERVER_TRAFFIC_SECRET_0 line";
        assert serverLine.startsWith("CLIENT_RANDOM") : "Line should start with CLIENT_RANDOM";
    }

    @Test
    public void testHandshakeSecretsLogging() throws Exception {
        // Clear the file for this test
        Files.deleteIfExists(keyLogFile);
        
        SecretKey clientHandshakeSecret = new SecretKeySpec(testSecret, "AES");
        SecretKey serverHandshakeSecret = new SecretKeySpec(testSecret, "AES");

        // Log the handshake secrets
        SSLKeyLogger.logQuicHandshakeSecrets(testClientRandom, clientHandshakeSecret, serverHandshakeSecret);

        // Verify the file was created and contains the expected entries
        assert Files.exists(keyLogFile) : "Key log file should exist";
        
        List<String> lines = Files.readAllLines(keyLogFile);
        assert lines.size() >= 2 : "Should have at least 2 lines for client and server handshake secrets";
        
        // Verify format of handshake lines
        String clientHandshakeLine = lines.stream()
            .filter(line -> line.contains("CLIENT_HANDSHAKE_TRAFFIC_SECRET"))
            .findFirst()
            .orElse("");
        assert !clientHandshakeLine.isEmpty() : "Should contain CLIENT_HANDSHAKE_TRAFFIC_SECRET line";
        
        String serverHandshakeLine = lines.stream()
            .filter(line -> line.contains("SERVER_HANDSHAKE_TRAFFIC_SECRET"))
            .findFirst()
            .orElse("");
        assert !serverHandshakeLine.isEmpty() : "Should contain SERVER_HANDSHAKE_TRAFFIC_SECRET line";
    }

    @Test
    public void testNullInputsHandling() throws Exception {
        // Test that null inputs are handled gracefully
        SSLKeyLogger.logQuicTrafficSecrets(null, null, null);
        SSLKeyLogger.logQuicHandshakeSecrets(null, null, null);
        
        // Should not throw any exceptions
    }
}