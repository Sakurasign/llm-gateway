<script setup lang="ts">
import AccountProxies from '../components/AccountProxies.vue'
</script>

<template>
  <section class="workspace-page" aria-labelledby="ips-heading">
    <div class="page-heading">
      <div>
        <h1 id="ips-heading">代理与 IP 管理</h1>
        <p>管理出站代理（HTTP / HTTPS / SOCKS5 / SOCKS5H），支持出口 IP 地区探测、AI 目标质量评分（OpenAI / ChatGPT / Claude / Gemini / Grok / Cloudflare 挑战）及服务器直连 IP 检测。</p>
      </div>
    </div>
    <AccountProxies />
  </section>
</template>
