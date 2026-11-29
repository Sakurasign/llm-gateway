package com.zhouyu.gateway.accounts;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;

@RestController
@RequestMapping("/admin/api/v1/codex-desktop")
public class CodexDesktopController {
    private static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
    private final CodexDesktopAccounts desktop;
    private final AccountPool pool;
    private final boolean enabled;

    public CodexDesktopController(CodexDesktopAccounts desktop, AccountPool pool,
                                  @Value("${GATEWAY_CODEX_DESKTOP_ENABLED:false}") boolean enabled) {
        this.desktop = desktop;
        this.pool = pool;
        this.enabled = enabled;
    }

    @GetMapping("/accounts")
    public Mono<Map<String, List<CodexDesktopAccounts.Summary>>> accounts(ServerHttpRequest request) {
        return local(request, () -> Map.of("data", pool.desktopAccounts()));
    }

    @org.springframework.context.event.EventListener(org.springframework.boot.context.event.ApplicationReadyEvent.class)
    public void migrateAccounts() {
        if (enabled) desktop.migrate(pool);
    }

    public record SwitchInput(long accountId) {}

    @PostMapping("/switch")
    public Mono<Map<String, Long>> switchAccount(ServerHttpRequest request, @RequestBody SwitchInput input) {
        return local(request, () -> {
            pool.applyDesktop(input.accountId());
            return Map.of("accountId", input.accountId());
        });
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<Map<String, String>> error(ResponseStatusException error) {
        return ResponseEntity.status(error.getStatusCode()).body(Map.of("message", error.getReason()));
    }

    private <T> Mono<T> local(ServerHttpRequest request, Callable<T> operation) {
        var remote = request.getRemoteAddress();
        var host = request.getURI().getHost();
        if (remote == null || remote.getAddress() == null || !remote.getAddress().isLoopbackAddress()
                || host == null || !LOOPBACK.contains(host.toLowerCase(Locale.ROOT))) {
            throw AccountPool.problem(HttpStatus.FORBIDDEN, "请在运行 Codex 的电脑上通过 localhost 打开此页面");
        }
        if (!enabled) throw AccountPool.problem(HttpStatus.SERVICE_UNAVAILABLE, "本机切号未启用，请设置 GATEWAY_CODEX_DESKTOP_ENABLED=true");
        return Mono.fromCallable(operation).subscribeOn(Schedulers.boundedElastic());
    }
}
