package dev.elcampeon.mutator;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class MutatorUnitTest {

    @Test
    void expandAvoidsDoubleExpansionAndPreservesUnicode() {
        assertEquals("{SEL}", Payloads.expand("{sel}", "{SEL}"));
        assertEquals("{sel}", Payloads.expand("{sel_lower}", "{SEL}"));

        byte[] spliced = Payloads.expandBytes("％2e/{sel}", "admin".getBytes(StandardCharsets.UTF_8));
        assertEquals("％2e/admin", new String(spliced, StandardCharsets.UTF_8));
    }

    @Test
    void fingerprintMasksVolatileAndKeepsLocationQueryDiffs() {
        Fingerprint fp = new Fingerprint();
        var b1 = new Fingerprint.Resp(302, "text/html", "/login?err=auth&nonce=550e8400-e29b-41d4-a716-446655440000", null, false, false, "req-111 ok");
        var b2 = new Fingerprint.Resp(302, "text/html", "/login?err=auth&nonce=660e8400-e29b-41d4-a716-446655440001", null, false, false, "req-222 ok");
        fp.learn(List.of(b1, b2), List.of(10, 10));

        var same = new Fingerprint.Resp(302, "text/html", "/login?err=auth&nonce=770e8400-e29b-41d4-a716-446655440002", null, false, false, "req-333 ok");
        var diffLoc = new Fingerprint.Resp(302, "text/html", "/login?next=/admin", null, false, false, "req-444 ok");

        assertTrue(fp.isBaseline(fp.key(same, null)));
        assertFalse(fp.isBaseline(fp.key(diffLoc, null)));
    }

    @Test
    void fingerprintLearnHandlesEmptyInput() {
        Fingerprint fp = new Fingerprint();
        assertDoesNotThrow(() -> fp.learn(List.of(), List.of()));
        assertEquals(0, fp.baselineKeyCount());
    }
}