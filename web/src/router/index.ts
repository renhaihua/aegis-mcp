import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import MainLayout from '../layouts/MainLayout.vue'
import OverviewView from '../views/OverviewView.vue'
import ApprovalsView from '../views/ApprovalsView.vue'
import GatewayView from '../views/GatewayView.vue'
import OpsNodesView from '../views/OpsNodesView.vue'
import PoliciesView from '../views/PoliciesView.vue'
import TokensView from '../views/TokensView.vue'
import AuditSettingsView from '../views/AuditSettingsView.vue'
import LoginView from '../views/LoginView.vue'
import ChangePasswordView from '../views/ChangePasswordView.vue'
import SSOCallbackView from '../views/SSOCallbackView.vue'
import NotFoundView from '../views/NotFoundView.vue'
import { getToken, getUser } from '../api/client'

const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: LoginView,
    meta: { title: '登录', public: true },
  },
  {
    path: '/change-password',
    name: 'change-password',
    component: ChangePasswordView,
    meta: { title: '修改密码' },
  },
  {
    path: '/sso/callback',
    name: 'sso-callback',
    component: SSOCallbackView,
    meta: { title: '单点登录', public: true },
  },
  {
    path: '/',
    component: MainLayout,
    children: [
      { path: '', name: 'overview', alias: '/overview', component: OverviewView, meta: { title: '总览看板' } },
      {
        path: 'approvals',
        name: 'approvals',
        component: ApprovalsView,
        meta: {
          title: '审批中心',
        },
      },
      {
        path: 'gateway',
        name: 'gateway',
        component: GatewayView,
        meta: {
          title: 'MCP 网关',
        },
      },
      {
        path: 'ops',
        name: 'ops',
        component: OpsNodesView,
        meta: {
          title: '交付与节点',
        },
      },
      {
        path: 'policies',
        name: 'policies',
        component: PoliciesView,
        meta: {
          title: '安全策略',
        },
      },
      {
        path: 'tokens',
        name: 'tokens',
        component: TokensView,
        meta: {
          title: 'Agent Token',
        },
      },
      {
        path: 'audit',
        name: 'audit',
        component: AuditSettingsView,
        meta: {
          title: '审计与设置',
        },
      },
      { path: ':pathMatch(.*)*', name: 'not-found', component: NotFoundView, meta: { title: '页面不存在' } },
    ],
  },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach((to) => {
  const token = getToken()
  if (!to.meta.public && !token) {
    return { path: '/login', query: { redirect: to.fullPath } }
  }
  if (to.path === '/login' && token) {
    const user = getUser()
    if (user?.must_change_pwd) {
      return { path: '/change-password' }
    }
    return { path: '/' }
  }
  if (token && to.path !== '/change-password' && to.path !== '/sso/callback') {
    const user = getUser()
    if (user?.must_change_pwd) {
      return { path: '/change-password' }
    }
  }
  return true
})

export default router
