package com.zhouyu.gateway.billing;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PricingServiceTest {

    private final PricingService pricing = new PricingService(new ObjectMapper(), "pricing.json");
    private final CostCalculator calculator = new CostCalculator();

    @BeforeEach
    void loadCatalog() {
        pricing.load();
    }

    @Test
    void appliesSub2RatesToActualModelBeforeTheAlias() {
        var claude = pricing.ruleFor("anthropic/claude-sonnet-4-6", "gpt-6-luna");
        var cost = calculator.calculate(claude, 1000, 500, 100, 200, CostCalculator.MultimodalUsage.none());
        assertThat(claude.virtualModel()).isEqualTo("claude-sonnet-4-6");
        assertThat(cost.microUsd()).isEqualTo(11_280);
        assertThat(pricing.ruleFor("models/gpt-6-luna-2026-01-01").virtualModel()).isEqualTo("gpt-6-luna");
    }

    @Test
    void includesCacheReadAndWriteWhenSelectingTheContextTier() {
        var model = pricing.ruleFor("gpt-6-luna");
        var below = calculator.calculate(model, 271_900, 4, 99, 1, CostCalculator.MultimodalUsage.none());
        var above = calculator.calculate(model, 271_900, 4, 100, 1, CostCalculator.MultimodalUsage.none());
        assertThat(below.tier().inputTokensLte()).isEqualTo(272_000);
        assertThat(above.tier().inputTokensLte()).isNull();
        assertThat(above.tier().outputPerMillion()).isEqualByComparingTo("0.75");
    }

    @Test
    void unknownModelHasNoPrice() {
        assertThat(pricing.ruleFor("cn:workbuddy-auto", "workbuddy-auto")).isNull();
    }
}
