<script setup lang="ts">
import AccountProxies from '../components/AccountProxies.vue'
</script>

<template>
  <section class="workspace-page" aria-labelledby="ips-heading">
    <div class="page-heading">
      <div>
        <h1 id="ips-heading">代理与 IP 管理</h1>
        <p>支持将机场订阅（订阅链接 / Clash YAML / V2Ray Base64 / VLESS / VMess / Trojan / SS / Hy2 / TUIC / sing-box）和各类住宅/静态 IP（<code>ip:port:user:pass</code> 等）自动拆分为独立节点入库，内置 Mihomo 内核与专用 TCP DNS 入口 IP 固定，开箱支持测速、AI 质量评分、浏览器授权与账号转发。</p>
      </div>
    </div>
    <AccountProxies />
  </section>
</template>
