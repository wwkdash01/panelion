<script setup lang="ts">
import {ref,computed} from 'vue'
import {tr,language} from '../../shared/i18n'
import LoginFlowCanvas from './LoginFlowCanvas.vue'
import DisplayPreferences from '../../shared/ui/DisplayPreferences.vue'
const context=JSON.parse(document.getElementById('identity-context')!.textContent!)
const busy=ref(false),username=ref(""),password=ref("")
const consent=computed(()=>context.mode==='oauth-consent')
const oauthLogin=computed(()=>context.mode==='oauth-login')
const logout=computed(()=>context.mode==='logout')
const error=computed(()=>context.error==='LOGIN_THROTTLED'?tr('登录尝试过多，请稍后重试。'):context.error?tr('用户名、密码或应用权限无效。'):'')
const text=(zh:string,en:string)=>language.value==='en'?en:zh
</script>
<template>
<div id="login"><LoginFlowCanvas/><div class="brand"><div class="brand-copy"><div class="brand-zh">hqit IdP</div><div class="brand-en">{{text('统一身份服务','Unified identity service')}}</div></div></div>
<div class="login-body"><div class="body"><div class="body-buttom">
<div class="title"><h1>{{consent?text('授权应用','Authorize app'):logout?text('退出登录','Sign out'):tr('登录')}}</h1></div><DisplayPreferences/>
<el-alert v-if="error" :title="error" type="error" :closable="false" show-icon role="alert"/>
<form class="user-name" :action="consent?'/oauth/consent':oauthLogin?'/oauth/login':logout?'/end-session':'/login'" method="post" @formdata="busy=true">
<input v-for="(value,key) in context.fields" :key="key" type="hidden" :name="String(key)" :value="String(value)"/>
<input type="hidden" name="csrf" :value="context.csrf"/>
<div v-if="consent" class="consent-details">
<p>{{context.details.client}} → {{context.details.resource}}</p>
<p><small>{{text('授权回调','Authorization callback')}}: {{context.details.redirect}}</small></p>
<ul><li v-for="scope in context.details.scopes" :key="scope.id">{{language==='en'?scope.label.en:scope.label.zh}}</li></ul>
<p>{{text('仅在当前账号权限内授权。','Access is limited to your account permissions.')}}</p>
</div>
<template v-else-if="!logout">
<label class="form-label" for="identity-username">{{tr('用户名')}}</label>
<el-input id="identity-username" v-model="username" name="username" class="userInput" autocomplete="username" :placeholder="tr('请输入用户名')" maxlength="120" required/>
<label class="form-label password-label" for="identity-password">{{tr('密码')}}</label>
<el-input id="identity-password" v-model="password" name="password" class="userInput" type="password" autocomplete="current-password" :placeholder="tr('请输入密码')" show-password maxlength="1024" required/>
</template>
<p v-else class="logout-description">{{text('退出当前浏览器中的所有已关联应用，其他设备保持登录。','Sign out of all linked applications in this browser. Other devices stay signed in.')}}</p>
<el-button v-if="consent" native-type="submit" name="decision" value="deny">{{text('取消','Cancel')}}</el-button>
<el-button native-type="submit" name="decision" value="allow" :loading="busy" class="login_btn" type="primary" size="large">{{consent?text('允许','Allow'):logout?text('退出所有应用','Sign out of all applications'):tr('登录')}}</el-button>
</form>
<a v-if="logout && context.cancelUrl" class="cancel" :href="context.cancelUrl">{{text('返回应用','Back to application')}}</a>
<p class="version-style">hqit IdP</p>
</div></div></div></div>
</template>
<style scoped lang="scss">
.consent-details{text-align:start;line-height:1.7;overflow-wrap:anywhere}.logout-description{line-height:1.7;text-align:start}.cancel{display:inline-block;margin-top:24px;color:var(--maps-accent)}

.user-name {
  margin-top: 28px;
  font-size: calc(18px * var(--maps-font-scale, 1));

  .form-label {
    display: block;
    text-align: left;
    font-size: calc(18px * var(--maps-font-scale, 1));
    height: 24px;
    line-height: 24px;
  }

  .userInput {
    width: 100%;
    margin-top: 10px;
  }

  .userInput :deep(.el-input__inner) {
    height: 55px;
    font-size: calc(18px * var(--maps-font-scale, 1));
  }
}

#login {
  height: 100%;
  width: 100%;
  position: relative;
  background: #060a12;
}

.brand {
  position: absolute;
  z-index: 2;
  top: 28px;
  left: 32px;
  display: flex;
  align-items: center;
  gap: 14px;
  pointer-events: none;
}

.brand-mark {
  width: 48px;
  height: 48px;
  border-radius: 12px;
  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
}

.brand-zh {
  font-size: calc(20px * var(--maps-font-scale, 1));
  font-weight: 650;
  color: #e8eef8;
  letter-spacing: 0.04em;
  line-height: 1.25;
}

.brand-en {
  margin-top: 2px;
  font-size: calc(12px * var(--maps-font-scale, 1));
  color: rgba(210, 222, 238, 0.72);
  letter-spacing: 0.02em;
}

.login-img {
  width: 100%;
  height: 100%;
  position: absolute;
  top: 0;
  left: 0;
  background-size: 100% 100%;
}

.login-body {
  width: 100%;
  height: 100vh;
  position: absolute;
  top: 0;
  left: 0;
  display: flex;
  justify-content: center;
  align-items: center;
}

.body {
  width: 580px;
}

.body-buttom {
  width: 100%;
  padding: 58px 80px 0;
  background-color: var(--maps-login-surface);
  text-align: center;
  box-shadow: 0 18px 60px rgba(4, 10, 22, 0.55);
  backdrop-filter: blur(8px);
}

.title {
  height: 56px;
  display: flex;
  justify-content: space-between;
  align-items: center;

  h1 {
    font-size: calc(42px * var(--maps-font-scale, 1));
    height: 56px;
    line-height: 56px;
    font-weight: bold;
  }
}

.sso-wait {
  margin: 28px 0 8px;
}

.sso-orb {
  position: relative;
  width: 132px;
  height: 132px;
  border: 0;
  padding: 0;
  background: transparent;
  cursor: pointer;
}

.sso-orb-sm {
  width: 56px;
  height: 56px;
}

.sso-ring {
  position: absolute;
  inset: 0;
  transform: rotate(-90deg);
}

.sso-ring-track,
.sso-ring-progress {
  fill: none;
  stroke-width: 5;
}

.sso-ring-track {
  stroke: #d5deea;
}

.sso-ring-progress {
  stroke: #364a68;
  stroke-linecap: round;
}

.sso-logo {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 84px;
  height: 84px;
  border-radius: 50%;
  transform: translate(-50%, -50%);
  box-shadow: 0 8px 22px rgba(24, 53, 96, 0.28);
}

.sso-orb-sm .sso-logo {
  width: 56px;
  height: 56px;
}

.sso-hint {
  margin: 16px 0 0;
  font-size: calc(13px * var(--maps-font-scale, 1));
  color: var(--maps-muted);
  line-height: 1.5;
}

.other-way {
  margin-top: 18px;
  border: 0;
  background: none;
  color: var(--maps-accent);
  font-size: calc(15px * var(--maps-font-scale, 1));
  cursor: pointer;
  text-decoration: underline;
  text-underline-offset: 3px;
}

.sso-secondary {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  margin-top: 28px;
}

.sso-secondary-label {
  font-size: calc(13px * var(--maps-font-scale, 1));
  color: var(--maps-muted);
}

.login_btn {
  width: 420px;
  height: 55px;
  margin-top: 25px;
  font-size: calc(18px * var(--maps-font-scale, 1));
  border-radius: 3px;
  border: none;
  background-color: #364a68;
  color: #fff;
}

.login_btn:hover {
  border: none !important;
}

.version-style {
  padding: 46px 0 33px 0;
  font-size: calc(16px * var(--maps-font-scale, 1));
  color: #cad5e5;
}

#login{min-height:100dvh;overflow:auto}.login-body{position:relative;min-height:100dvh;height:auto;padding:110px 20px 32px;box-sizing:border-box}.body{width:min(580px,100%)}.body-buttom{padding:32px clamp(18px,5vw,60px) 0;box-sizing:border-box}.title{margin-bottom:16px}.login_btn{width:100%}.password-label{margin-top:20px}.brand{left:20px;top:22px}.brand-en{max-width:80vw}.version-style{padding:24px 0}.el-alert{margin-top:16px}.sso-secondary a{color:var(--maps-accent)}
</style>
