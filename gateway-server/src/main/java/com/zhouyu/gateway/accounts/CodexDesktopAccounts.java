package com.zhouyu.gateway.accounts;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.zhouyu.gateway.config.CredentialCipher;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.tomlj.Toml;
import org.tomlj.TomlParseResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

@Service
class CodexDesktopAccounts {
    private static final String VAULT_SCOPE = "codex-desktop-accounts:v1";
    private static final String AUTH_CLAIM = "https://api.openai.com/auth";
    private final ObjectMapper mapper;
    private final CredentialCipher cipher;
    private final Path home;
    private final Path vaultPath;

    CodexDesktopAccounts(ObjectMapper mapper, CredentialCipher cipher,
                         @Value("${GATEWAY_CODEX_HOME:${CODEX_HOME:}}") String directory) {
        this.mapper = mapper;
        this.cipher = cipher;
        this.home = (directory.isBlank() ? Path.of(System.getProperty("user.home"), ".codex") : Path.of(directory))
                .toAbsolutePath().normalize();
        this.vaultPath = home.resolve("sakura-desktop-accounts.bin");
    }

    record Summary(long id, String name, String plan, boolean active, boolean desktopReady) {}
    private record Profile(String name, ObjectNode token, String updatedAt) {}
    private record Vault(Map<String, Profile> accounts, String appliedId) {}

    void migrate(AccountPool pool) {
        if (!Files.exists(vaultPath, LinkOption.NOFOLLOW_LINKS)) return;
        Vault vault = readVault();
        vault.accounts().forEach((id, profile) -> {
            ObjectNode token = profile.token();
            ObjectNode current = id.equals(vault.appliedId()) ? activeToken(token, true) : null;
            if (current != null) token = current.put("desktop_applied", true);
            pool.importDesktop(id, profile.name(), token);
        });
        try {
            Files.move(vaultPath, home.resolve("sakura-desktop-accounts.bin.migrated"), StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw problem(HttpStatus.INTERNAL_SERVER_ERROR, "旧桌面账号已导入，无法归档旧凭据文件");
        }
    }

    ObjectNode activeToken(ObjectNode saved, boolean applied) {
        if (!applied || !fileStoreAllowsRead()) return null;
        var local = localToken();
        if (local == null) return null;
        String identity = identity(saved);
        if (identity == null || !identity.equals(identity(local))) return null;
        var updated = saved.deepCopy();
        updated.setAll(local);
        long expiry = Sub2ApiImport.epoch(claims(local.path("access_token").asText()).path("exp"));
        if (expiry > 0) updated.put("expires_at", expiry);
        return updated;
    }

    boolean ready(ObjectNode token) {
        return List.of("id_token", "access_token", "refresh_token", "chatgpt_account_id").stream()
                .noneMatch(key -> token.path(key).asText().isBlank())
                && !claims(token.path("id_token").asText()).isMissingNode();
    }

    void apply(ObjectNode credential) {
        if (!ready(credential)) throw problem(HttpStatus.CONFLICT, "此账号缺少桌面登录凭据，请重新授权");
        Path config = home.resolve("config.toml");
        String original = readConfig(config);
        TomlParseResult parsed = parseConfig(original);
        requireFileStore(parsed);
        String providerConfig = officialProvider(original, parsed);
        var auth = mapper.createObjectNode().put("auth_mode", "chatgpt").putNull("OPENAI_API_KEY")
                .put("last_refresh", Instant.now().toString());
        auth.putObject("tokens").setAll(mapper.createObjectNode()
                .put("id_token", credential.path("id_token").asText())
                .put("access_token", credential.path("access_token").asText())
                .put("refresh_token", credential.path("refresh_token").asText())
                .put("account_id", credential.path("chatgpt_account_id").asText()));
        boolean configWritten = false;
        try {
            if (!providerConfig.equals(original)) {
                writeAtomic(config, providerConfig.getBytes(StandardCharsets.UTF_8));
                configWritten = true;
            }
            writeAtomic(home.resolve("auth.json"), mapper.writerWithDefaultPrettyPrinter().writeValueAsBytes(auth));
        } catch (IOException e) {
            try {
                if (configWritten) writeAtomic(config, original.getBytes(StandardCharsets.UTF_8));
            } catch (IOException rollback) {
                throw problem(HttpStatus.INTERNAL_SERVER_ERROR, "写入登录失败，且恢复 Codex 配置失败");
            }
            throw problem(HttpStatus.INTERNAL_SERVER_ERROR, "无法写入 Codex 登录，请关闭 Codex 后重试");
        }
    }

    private ObjectNode localToken() {
        try {
            var auth = mapper.readTree(Files.readAllBytes(home.resolve("auth.json")));
            if (auth == null || !"chatgpt".equals(auth.path("auth_mode").asText()) || !(auth.path("tokens") instanceof ObjectNode tokens)) return null;
            var source = tokens.deepCopy().put("chatgpt_account_id", tokens.path("account_id").asText());
            return ready(source) ? source : null;
        } catch (IOException e) {
            return null;
        }
    }

    private String identity(ObjectNode token) {
        try { return Sub2ApiImport.fromOAuth(mapper, token).externalId(); }
        catch (ResponseStatusException e) { return null; }
    }

    private JsonNode claims(String jwt) {
        String[] parts = jwt.split("\\.", 3);
        if (parts.length == 3) {
            try {
                var value = mapper.readTree(Base64.getUrlDecoder().decode(parts[1]));
                if (value != null && value.isObject()) return value;
            } catch (IOException | IllegalArgumentException ignored) { }
        }
        return mapper.missingNode();
    }

    String plan(ObjectNode token) {
        return claims(token.path("id_token").asText()).path(AUTH_CLAIM).path("chatgpt_plan_type").asText(null);
    }

    private Vault readVault() {
        try {
            return mapper.readValue(cipher.decrypt(Files.readAllBytes(vaultPath), VAULT_SCOPE), Vault.class);
        } catch (IOException | RuntimeException e) {
            throw problem(HttpStatus.INTERNAL_SERVER_ERROR, "无法解密桌面账号，请检查网关加密密钥");
        }
    }

    private String readConfig(Path config) {
        try { return Files.exists(config) ? Files.readString(config) : ""; }
        catch (IOException e) { throw problem(HttpStatus.CONFLICT, "无法读取 Codex 配置"); }
    }

    private static TomlParseResult parseConfig(String config) {
        var parsed = Toml.parse(config);
        if (parsed.hasErrors()) throw problem(HttpStatus.CONFLICT, "Codex config.toml 无法解析，请修复后重试");
        return parsed;
    }

    private boolean fileStoreAllowsRead() {
        try { requireFileStore(parseConfig(readConfig(home.resolve("config.toml")))); return true; }
        catch (ResponseStatusException e) { return false; }
    }

    private static void requireFileStore(TomlParseResult config) {
        if (config.contains("cli_auth_credentials_store") && !"file".equals(config.get("cli_auth_credentials_store"))) {
            throw problem(HttpStatus.CONFLICT, "本机切号支持 Codex 的 file 凭据存储，请将 cli_auth_credentials_store 设为 file");
        }
        if ("api".equals(config.get("forced_login_method"))) {
            throw problem(HttpStatus.CONFLICT, "Codex 当前配置仅允许 API 登录，请先允许 ChatGPT 登录");
        }
    }

    private static String officialProvider(String source, TomlParseResult parsed) {
        var lines = source.split("(?<=\\n)", -1);
        for (var setting : Map.of("model_provider", "openai", "chatgpt_base_url", "https://chatgpt.com/backend-api").entrySet()) {
            var position = parsed.inputPositionOf(setting.getKey());
            if (position == null || setting.getValue().equals(parsed.get(setting.getKey()))) continue;
            int index = position.line() - 1;
            String line = lines[index];
            var value = Pattern.compile("^(\\s*(?:[\"']?" + setting.getKey()
                    + "[\"']?)\\s*=\\s*)(?:\"[^\"\\\\]*\"|'[^']*')(\\s*(?:#[^\\r\\n]*)?)(\\r?\\n)?$").matcher(line);
            if (!value.matches()) throw problem(HttpStatus.CONFLICT, "请在 Codex config.toml 中恢复官方 OpenAI 提供方后重试");
            lines[index] = value.group(1) + '"' + setting.getValue() + '"' + value.group(2) + (value.group(3) == null ? "" : value.group(3));
        }
        return String.join("", lines);
    }

    private void writeAtomic(Path path, byte[] data) throws IOException {
        Files.createDirectories(home);
        if (Files.isSymbolicLink(path)) throw new IOException("Symbolic link");
        Path temp = Files.getFileStore(home).supportsFileAttributeView("posix")
                ? Files.createTempFile(home, ".sakura-", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                : Files.createTempFile(home, ".sakura-", ".tmp");
        try {
            Files.write(temp, data);
            Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally { Files.deleteIfExists(temp); }
    }

    private static ResponseStatusException problem(HttpStatus status, String message) {
        return AccountPool.problem(status, message);
    }
}
