<script setup lang="ts">
import AccountProxies from '../components/AccountProxies.vue'
</script>

<template>
  <section class="workspace-page" aria-labelledby="ips-heading">
    <div class="page-heading">
      <div>
        <h1 id="ips-heading">IP 管理</h1>
        <p>管理出站代理 IP（HTTP / SOCKS5），支持连通性测试，保存后可在「GPT 账号工具」与「GPT 2FA 管理」中直接下拉选用。</p>
      </div>
    </div>
    <AccountProxies />
  </section>
</template>
