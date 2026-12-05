<template>
  <div class="min-h-screen flex bg-slate-950 text-slate-100">
    <!-- 极简 7 菜单侧边栏 -->
    <aside class="w-60 border-r border-slate-800/80 bg-slate-900/60 flex flex-col">
      <div class="px-5 py-5 border-b border-slate-800/80">
        <div class="flex items-center gap-2.5">
          <div class="w-8 h-8 rounded-lg bg-sky-500/20 border border-sky-400/40 flex items-center justify-center text-sky-400 font-bold">
            A
          </div>
          <div>
            <div class="font-semibold tracking-tight text-slate-100 leading-tight">AegisMCP</div>
            <div class="text-xs text-slate-400">AI 运维与交付安全网关</div>
          </div>
        </div>
      </div>

      <nav class="flex-1 p-3 space-y-1">
        <router-link
          v-for="item in visibleNavItems"
          :key="item.to"
          :to="item.to"
          class="flex items-center justify-between px-3 py-2.5 rounded-lg text-sm transition-colors"
          :class="isActive(item.to)
            ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30 font-medium'
            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'"
        >
          <span>{{ item.label }}</span>
          <span v-if="item.badge" class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
            {{ item.badge }}
          </span>
        </router-link>
      </nav>

      <div class="p-4 border-t border-slate-800/80 text-xs text-slate-500">
        <div class="flex items-center gap-2">
          <span class="w-2 h-2 rounded-full bg-emerald-400"></span>
          <span>Gateway Online · v{{ serverVersion }}</span>
        </div>
      </div>
    </aside>

    <!-- 主内容区 -->
    <main class="flex-1 flex flex-col min-w-0">
      <header class="h-14 px-6 border-b border-slate-800/80 flex items-center justify-between bg-slate-950/80">
        <h1 class="text-base font-medium text-slate-100">{{ currentTitle }}</h1>
        <div class="flex items-center gap-3 text-xs text-slate-400">
          <span class="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800">MCP :9090 (/mcp &amp; /sse)</span>
          <n-button size="tiny" quaternary @click="toggleTheme">
            {{ isDark ? '暗色' : '浅色' }}
          </n-button>
          <n-dropdown :options="userMenuOptions" trigger="click" @select="handleUserMenu">
            <span class="px-2.5 py-1 rounded-md bg-slate-900 border border-slate-800 text-slate-300 cursor-pointer hover:border-sky-500/50">
              {{ user?.username }} ({{ user?.role_name || 'user' }})
            </span>
          </n-dropdown>
        </div>
      </header>
      <div class="flex-1 p-6 overflow-auto">
        <router-view />
      </div>
    </main>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { apiFetch, clearSession, getUser } from '../api/client'
import { isDark, toggleTheme } from '../composables/useTheme'

const route = useRoute()
const router = useRouter()
const user = computed(() => getUser())

// Server version comes from /api/health so the footer never drifts from the
// binary actually running (previously hardcoded v0.2.0).
const serverVersion = ref('dev')
onMounted(async () => {
  try {
    const health = await apiFetch<{ version?: string }>('/api/health')
    if (health?.version) serverVersion.value = health.version
  } catch {
    // health is public; failure only means we keep the placeholder
  }
})

interface NavItem {
  to: string
  label: string
  badge?: string
  // anyPermission: the menu entry is shown when the user holds at least one
  // of these permissions. Empty means always visible.
  anyPermission?: string[]
}

const navItems: NavItem[] = [
  { to: '/', label: '总览看板', anyPermission: ['overview:read'] },
  { to: '/approvals', label: '审批中心', badge: 'IM', anyPermission: ['approval:read'] },
  { to: '/gateway', label: 'MCP 网关', badge: 'Proxy', anyPermission: ['gateway:read'] },
  { to: '/ops', label: '交付与节点', badge: 'Ops', anyPermission: ['node:read', 'ops:read'] },
  { to: '/policies', label: '安全策略', anyPermission: ['policy:read'] },
  { to: '/tokens', label: 'Agent Token', anyPermission: ['token:read'] },
  { to: '/audit', label: '审计与设置', anyPermission: ['audit:read', 'settings:read'] },
]

// Menus are hidden when the role lacks every read permission for that module,
// matching what the API would answer with 403 anyway.
const visibleNavItems = computed(() => {
  const perms = user.value?.permissions || []
  if (perms.length === 0) return navItems
  return navItems.filter((item) => {
    if (!item.anyPermission || item.anyPermission.length === 0) return true
    return item.anyPermission.some((p) => perms.includes(p) || perms.includes('*'))
  })
})

const userMenuOptions = [
  { label: '修改密码', key: 'change-password' },
  { label: '退出登录', key: 'logout' },
]

const currentTitle = computed(() => (route.meta.title as string) || 'AegisMCP')

function isActive(path: string): boolean {
  if (path === '/') return route.path === '/'
  return route.path.startsWith(path)
}

function handleUserMenu(key: string) {
  if (key === 'change-password') {
    router.push('/change-password')
    return
  }
  if (key === 'logout') handleLogout()
}

function handleLogout() {
  clearSession()
  router.push('/login')
}
</script>
