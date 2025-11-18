(function(){
  const API_BASE = window.API_BASE || (location.origin.startsWith('http') ? location.origin : '');
  window.getAuthToken = () => localStorage.getItem('authToken');
  window.getAuthUser = () => {
    const u = localStorage.getItem('authUser');
    return u ? JSON.parse(u) : null;
  };
  window.setAuth = (token, user) => {
    if(token) localStorage.setItem('authToken', token);
    if(user) localStorage.setItem('authUser', JSON.stringify(user));
  };
  window.clearAuth = () => {
    localStorage.removeItem('authToken');
    localStorage.removeItem('authUser');
  };
  window.getAuthHeaders = () => {
    const token = window.getAuthToken();
    return token ? { 'Authorization': `Bearer ${token}` } : {};
  };
  window.logout = async () => {
    try{
      const token = window.getAuthToken();
      if(token){
        await fetch(`${API_BASE}/api/auth/logout`, {
          method:'POST',
          headers: window.getAuthHeaders()
        }).catch(()=>{});
      }
      window.clearAuth();
      location.href = '/login';
    }catch(e){
      window.clearAuth();
      location.href = '/login';
    }
  };
  window.requireAuth = (roles = []) => {
    const user = window.getAuthUser();
    if(!user){
      location.href = '/login';
      return false;
    }
    if(roles.length && !roles.includes(user.role)){
      alert('ليس لديك صلاحية للوصول إلى هذه الصفحة');
      location.href = '/home';
      return false;
    }
    return true;
  };
})();



