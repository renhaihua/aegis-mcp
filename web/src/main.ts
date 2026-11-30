import { createApp } from 'vue'
import naive from 'naive-ui'
import App from './App.vue'
import router from './router'
import './style.css'

const app = createApp(App).use(naive).use(router)
router.isReady().then(() => {
  app.mount('#app')
})
