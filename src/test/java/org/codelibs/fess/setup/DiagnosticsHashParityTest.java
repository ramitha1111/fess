/*
 * Copyright 2012-2025 CodeLibs Project and the Others.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.codelibs.fess.setup;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import org.codelibs.fess.crypto.bcrypt.BCrypt;
import org.codelibs.fess.helper.PasswordHashHelper;
import org.codelibs.fess.mylasta.direction.FessConfig;
import org.codelibs.fess.unit.UnitFessTestCase;
import org.codelibs.fess.util.ComponentUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;

/**
 * fess-setup cannot use {@link PasswordHashHelper}, which needs the DI container, so
 * {@link Diagnostics#matchesStored(String, String, String)} decides a password against a stored hash
 * on its own. This runs the same stored values through both and requires the same answer, so that
 * {@code check} does not report the admin password differently from the running Fess. Where the
 * setup side answers {@code null} (a hash only a plugin can verify), the webapp without that plugin
 * answers {@code false}.
 */
public class DiagnosticsHashParityTest extends UnitFessTestCase {

    private static final String[] PASSWORDS = { "admin", "Other-Pass-1" };

    private static final String[] DIGEST_ALGORITHMS = { "sha256", "SHA-256", "sha512", "sha-512", "md5", "unknown", null };

    private final PasswordHashHelper passwordHashHelper = new PasswordHashHelper();

    private String digestAlgorithm;

    @Override
    protected void setUp(final TestInfo testInfo) throws Exception {
        super.setUp(testInfo);
        ComponentUtil.setFessConfig(new FessConfig.SimpleImpl() {
            private static final long serialVersionUID = 1L;

            @Override
            public String getAppDigestAlgorithm() {
                return digestAlgorithm;
            }
        });
    }

    @Override
    protected void tearDown(final TestInfo testInfo) throws Exception {
        ComponentUtil.setFessConfig(null);
        super.tearDown(testInfo);
    }

    /** The stored values: BCrypt in every version Fess reads, malformed ones, legacy digests and an unknown id. */
    private static List<String> storedValues() throws Exception {
        final List<String> values = new ArrayList<>();
        for (final String password : PASSWORDS) {
            // the lowest cost keeps the test fast; the cost is read from the hash when it is verified
            final String hash = BCrypt.hashpw(password, BCrypt.gensalt(4));
            values.add("{bcrypt}" + hash);
            values.add("{bcrypt}$2b$" + hash.substring(4));
            values.add("{bcrypt}$2y$" + hash.substring(4));
            // $2x$ marks the crypt_blowfish sign-extension bug and is refused by both
            values.add("{bcrypt}$2x$" + hash.substring(4));
            for (final String algorithm : new String[] { "SHA-256", "SHA-512", "MD5" }) {
                final String hex =
                        HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(password.getBytes(StandardCharsets.UTF_8)));
                values.add(hex);
                values.add(hex.toUpperCase(Locale.ROOT));
            }
        }
        values.add("{bcrypt}not-a-hash");
        values.add("{bcrypt}");
        values.add("{bcrypt");
        values.add("abc");
        values.add("zz");
        return values;
    }

    @Test
    public void test_matchesStored_agreesWithPasswordHashHelper() throws Exception {
        int matches = 0;
        for (final String stored : storedValues()) {
            for (final String algorithm : DIGEST_ALGORITHMS) {
                digestAlgorithm = algorithm;
                for (final String password : PASSWORDS) {
                    final Boolean setup = Diagnostics.matchesStored(password, stored, algorithm);
                    final boolean webapp = passwordHashHelper.matches(password, stored);
                    final String fixture = "password=" + password + ", stored=" + stored + ", app.digest.algorithm=" + algorithm;
                    assertTrue(fixture, setup != null);
                    assertEquals(fixture, webapp, setup.booleanValue());
                    matches += webapp ? 1 : 0;
                }
            }
        }
        // guards against a fixture set in which nothing matches, which would make the comparison vacuous
        assertTrue(String.valueOf(matches), matches > 0);
    }

    @Test
    public void test_matchesStored_cannotVerifyWhatOnlyAPluginReads() {
        digestAlgorithm = "sha256";
        for (final String stored : new String[] { "{pbkdf2}abc", "{BCRYPT}" + BCrypt.hashpw("admin", BCrypt.gensalt(4)), "{}abc" }) {
            assertTrue(stored, Diagnostics.matchesStored("admin", stored, "sha256") == null);
            assertFalse(stored, passwordHashHelper.matches("admin", stored));
        }
    }
}
