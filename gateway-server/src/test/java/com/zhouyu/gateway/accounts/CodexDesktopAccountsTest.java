package com.zhouyu.gateway.accounts;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.zhouyu.gateway.config.CredentialCipher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.server.ResponseStatusException;
import org.tomlj.Toml;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CodexDesktopAccountsTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final CredentialCipher cipher = new CredentialCipher("", "isolated-test-gateway-secret");
    @TempDir Path directory;

    @Test
    void writesNativeLoginAndReadsRefreshedCredentialsOnlyForTheMatchingIdentity() throws Exception {
        var desktop = new CodexDesktopAccounts(mapper, cipher, directory.toString());
        var config = directory.resolve("config.toml");
        Files.writeString(config, "model_provider = \"custom\" # keep\r\n[model_providers.custom]\r\nname = \"Sakura\"\r\n");
        var first = profile("first", "first-refresh").credential();
        var second = profile("second", "second-refresh").credential();
        desktop.apply(first);
        assertThat(auth(directory).path("auth_mode").asText()).isEqualTo("chatgpt");
        assertThat(auth(directory).path("tokens").path("account_id").asText()).isEqualTo("workspace-first");
        assertThat(Files.readString(config)).isEqualTo("model_provider = \"openai\" # keep\r\n[model_providers.custom]\r\nname = \"Sakura\"\r\n");
        assertThat(Toml.parse(config).getString("model_providers.custom.name")).isEqualTo("Sakura");
        assertThat(desktop.activeToken(first, false)).isNull();
        assertThat(desktop.activeToken(second, true)).isNull();

        var updated = (ObjectNode) auth(directory);
        ((ObjectNode) updated.path("tokens")).put("refresh_token", "first-refreshed-by-codex");
        Files.writeString(directory.resolve("auth.json"), updated.toString());
        var captured = desktop.activeToken(first, true);
        assertThat(captured.path("refresh_token").asText()).isEqualTo("first-refreshed-by-codex");
        desktop.apply(second);
        assertThat(auth(directory).path("tokens").path("account_id").asText()).isEqualTo("workspace-second");
        desktop.apply(captured);
        assertThat(auth(directory).path("tokens").path("refresh_token").asText()).isEqualTo("first-refreshed-by-codex");
    }

    @Test
    void requiresFileModeAndRollsBackProviderWhenAuthFileCannotBeReplaced() throws Exception {
        var desktop = new CodexDesktopAccounts(mapper, cipher, directory.toString());
        var token = profile("first", "first-refresh").credential();
        Path config = directory.resolve("config.toml");
        Files.writeString(config, "cli_auth_credentials_store = \"keyring\"\n");
        assertThatThrownBy(() -> desktop.apply(token)).isInstanceOf(ResponseStatusException.class).hasMessageContaining("file");
        Path auth = directory.resolve("auth.json");
        assertThat(auth).doesNotExist();
        String custom = "model_provider = \"custom\"\n";
        Files.writeString(config, custom);
        Files.createDirectory(auth);
        Files.writeString(auth.resolve("locked"), "fixture");
        assertThatThrownBy(() -> desktop.apply(token)).isInstanceOf(ResponseStatusException.class).hasMessageContaining("写入");
        assertThat(Files.readString(config)).isEqualTo(custom);
    }

    private JsonNode auth(Path path) throws Exception {
        return mapper.readTree(Files.readAllBytes(path.resolve("auth.json")));
    }

    private AccountPool.Registration profile(String user, String refresh) {
        long expiry = Instant.now().plusSeconds(3600).getEpochSecond();
        String identity = "\"chatgpt_account_id\":\"workspace-" + user + "\",\"chatgpt_user_id\":\"" + user + "\",\"chatgpt_plan_type\":\"plus\"";
        String claims = "{\"exp\":" + expiry + ",\"email\":\"" + user + "@example.invalid\",\"https://api.openai.com/auth\":{" + identity + "}}";
        String jwt = "eyJhbGciOiJub25lIn0." + Base64.getUrlEncoder().withoutPadding().encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".fixture";
        var token = mapper.createObjectNode().put("access_token", jwt).put("id_token", jwt).put("refresh_token", refresh);
        var registration = Sub2ApiImport.fromOAuth(mapper, token);
        registration.credential().put("id_token", jwt);
        return registration;
    }
}
