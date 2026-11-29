package com.zhouyu.gateway.billing;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 定价服务：加载并缓存 {@link PriceRule}。
 *
 * <p>以随包发布的 Sub2API 模型价格为主，保留本地规则的倍率和多模态配置。
 */
@Service
public class PricingService {

    private static final Logger log = LoggerFactory.getLogger(PricingService.class);
    private static final Pattern CONTEXT_FIELD = Pattern.compile("(?:input|output)_cost_per_token_above_(\\d+)k_tokens");
    private static final Pattern VERSION = Pattern.compile("-(?:20\\d{2}-\\d{2}-\\d{2}|20\\d{6})(?:-v\\d+:\\d+)?$");
    // Token prices from Sub2API's configured mirror, Wei-Shaw/model-price-repo@5efca9b14c9ae3bafce4765434143eec289a741b.
    private static final String SUB2_PRICING = "sub2api-pricing.json";

    private final ObjectMapper mapper;
    private final String pricingFile;
    private volatile Map<String, PriceRule> rules = Map.of();

    public PricingService(ObjectMapper mapper,
                          @Value("${gateway.pricing.file:pricing.json}") String pricingFile) {
        this.mapper = mapper;
        this.pricingFile = pricingFile;
    }

    @PostConstruct
    public void load() {
        Map<String, PriceRule> loaded = new HashMap<>();
        try (InputStream in = new ClassPathResource(pricingFile).getInputStream()) {
            JsonNode root = mapper.readTree(in);
            JsonNode models = root.get("models");
            if (models != null && models.isObject()) {
                var it = models.fields();
                while (it.hasNext()) {
                    var entry = it.next();
                    String model = entry.getKey().toLowerCase(Locale.ROOT);
                    loaded.put(model, parseRule(model, entry.getValue()));
                }
            }
        } catch (Exception e) {
            log.error("本地定价文件 {} 加载失败", pricingFile, e);
        }
        try (InputStream in = new ClassPathResource(SUB2_PRICING).getInputStream()) {
            JsonNode catalog = mapper.reader().with(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS).readTree(in);
            catalog.fields().forEachRemaining(entry -> {
                String model = entry.getKey().toLowerCase(Locale.ROOT);
                loaded.put(model, sub2Rule(model, entry.getValue(), loaded.get(model)));
            });
            log.info("Sub2API 模型定价已加载: {} 条", catalog.size());
        } catch (Exception e) {
            log.error("Sub2API 模型定价加载失败", e);
        }
        this.rules = Map.copyOf(loaded);
    }

    private static PriceRule sub2Rule(String model, JsonNode node, PriceRule local) {
        BigDecimal input = perMillion(node, "input_cost_per_token");
        BigDecimal output = perMillion(node, "output_cost_per_token");
        BigDecimal write = perMillion(node, "cache_creation_input_token_cost");
        BigDecimal read = perMillion(node, "cache_read_input_token_cost");
        List<PriceRule.Tier> tiers = new ArrayList<>();
        long threshold = node.path("long_context_input_token_threshold").asLong();
        if (node.has("long_context_input_token_threshold") || node.has("long_context_input_cost_multiplier")
                || node.has("long_context_output_cost_multiplier")) {
            BigDecimal inputMultiplier = multiplier(node, "long_context_input_cost_multiplier");
            BigDecimal outputMultiplier = multiplier(node, "long_context_output_cost_multiplier");
            if (threshold > 0 && (inputMultiplier.compareTo(BigDecimal.ONE) > 0 || outputMultiplier.compareTo(BigDecimal.ONE) > 0)) {
                tiers.add(new PriceRule.Tier(threshold, input, output, write, read));
                input = input.multiply(inputMultiplier);
                output = output.multiply(outputMultiplier);
                write = write.multiply(inputMultiplier);
                read = read.multiply(inputMultiplier);
            }
        } else {
            long minThousands = Long.MAX_VALUE;
            var fields = node.fieldNames();
            while (fields.hasNext()) {
                var match = CONTEXT_FIELD.matcher(fields.next());
                if (match.matches()) minThousands = Math.min(minThousands, Long.parseLong(match.group(1)));
            }
            if (minThousands != Long.MAX_VALUE) {
                String suffix = "_above_" + minThousands + "k_tokens";
                tiers.add(new PriceRule.Tier(minThousands * 1_000, input, output, write, read));
                if (node.has("input_cost_per_token" + suffix)) input = perMillion(node, "input_cost_per_token" + suffix);
                if (node.has("output_cost_per_token" + suffix)) output = perMillion(node, "output_cost_per_token" + suffix);
                if (node.has("cache_creation_input_token_cost" + suffix)) write = perMillion(node, "cache_creation_input_token_cost" + suffix);
                if (node.has("cache_read_input_token_cost" + suffix)) read = perMillion(node, "cache_read_input_token_cost" + suffix);
            }
        }
        tiers.add(new PriceRule.Tier(null, input, output, write, read));
        return new PriceRule(model, List.copyOf(tiers), local == null ? BigDecimal.ONE : local.channelMultiplier(),
                local == null ? BigDecimal.ONE : local.groupDiscount(),
                local == null ? PriceRule.MultimodalPricing.none() : local.multimodal());
    }

    private static BigDecimal multiplier(JsonNode node, String field) {
        BigDecimal value = dec(node, field);
        return value.signum() > 0 ? value : BigDecimal.ONE;
    }

    private static BigDecimal perMillion(JsonNode node, String field) {
        return dec(node, field).movePointRight(6);
    }

    private PriceRule parseRule(String model, JsonNode node) {
        List<PriceRule.Tier> tiers = new ArrayList<>();
        JsonNode tierArr = node.get("tiers");
        if (tierArr != null && tierArr.isArray()) {
            for (JsonNode t : tierArr) {
                tiers.add(new PriceRule.Tier(
                        t.has("inputTokensLte") && !t.get("inputTokensLte").isNull()
                                ? t.get("inputTokensLte").asLong() : null,
                        dec(t, "input"),
                        dec(t, "output"),
                        dec(t, "cacheWrite"),
                        dec(t, "cacheRead")));
            }
        }
        PriceRule.MultimodalPricing mm = PriceRule.MultimodalPricing.none();
        JsonNode mmNode = node.get("multimodal");
        if (mmNode != null && mmNode.isObject()) {
            mm = new PriceRule.MultimodalPricing(
                    nullableDec(mmNode, "imagePerUnit"),
                    nullableDec(mmNode, "audioPerSecond"),
                    nullableDec(mmNode, "videoPerSecond"));
        }
        return new PriceRule(model, tiers,
                dec(node, "channelMultiplier"),
                dec(node, "groupDiscount"),
                mm);
    }

    private static BigDecimal dec(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return (v == null || v.isNull()) ? BigDecimal.ZERO : new BigDecimal(v.asText());
    }

    /** 与 dec 的区别：缺省返回 null 而不是 0（多模态未配置项应视为"不按此计费"）。 */
    private static BigDecimal nullableDec(JsonNode node, String field) {
        JsonNode v = node.get(field);
        return (v == null || v.isNull()) ? null : new BigDecimal(v.asText());
    }

    /**
     * 查询某虚拟模型的定价。未配置返回 null。
     */
    public PriceRule ruleFor(String virtualModel) {
        if (virtualModel == null || virtualModel.isBlank()) return null;
        String name = virtualModel.trim().toLowerCase(Locale.ROOT).replaceFirst("^(?:cn|global):", "");
        PriceRule rule = rules.get(name);
        if (rule != null) return rule;
        int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        rule = rules.get(name);
        if (rule != null) return rule;
        return rules.get(VERSION.matcher(name).replaceFirst(""));
    }

    public PriceRule ruleFor(String upstreamModel, String virtualModel) {
        PriceRule upstream = ruleFor(upstreamModel);
        return upstream == null ? ruleFor(virtualModel) : upstream;
    }

    public Map<String, PriceRule> allRules() {
        return rules;
    }
}

