// 모든 페이지 공통: 로그인 상태를 확인해 네비게이션에 로그인/회원가입 또는 닉네임/로그아웃을 표시한다.
// 사용법: 각 페이지 </body> 앞에  <script src="/js/auth.js"></script>
// 페이지에 이미 로그인 버튼(<a href="login.html">)이 있으면 새로 만들지 않고 그것을 재사용한다.
// 다른 스크립트에서는  FindMeAuth.ready.then((user) => { ... })  로 로그인 여부를 알 수 있다. (user 또는 null)
(function () {
    async function fetchMe() {
        try {
            const res = await fetch('/api/auth/me');
            if (!res.ok) return null;
            const data = await res.json();
            return data.user || null;
        } catch (e) {
            return null;        // 서버가 없거나 file:// 로 열었을 때는 비로그인으로 취급
        }
    }

    function makeItem(child) {
        const li = document.createElement('li');
        li.className = 'nav-item';
        li.appendChild(child);
        return li;
    }

    function makeLink(text, href) {
        const a = document.createElement('a');
        a.className = 'nav-link';
        a.href = href;
        a.textContent = text;
        return a;
    }

    // 페이지에 미리 넣어 둔 로그인 버튼 (예: homepage.html 네비게이션)
    function findStaticLogin(collapse) {
        return collapse.querySelector('a[href^="login.html"], a[href^="/login.html"]');
    }

    function render(user) {
        const collapse = document.querySelector('.navbar-collapse');
        if (!collapse || collapse.dataset.authRendered) return;   // 네비게이션이 없거나 이미 그렸으면 중단
        collapse.dataset.authRendered = '1';

        const next = encodeURIComponent(location.pathname + location.search);
        const staticLogin = findStaticLogin(collapse);
        const staticItem = staticLogin ? staticLogin.closest('li') : null;

        if (user) {
            // 로그인 상태: 미리 넣어 둔 로그인 버튼은 없애고 닉네임/로그아웃으로 대체
            if (staticItem) staticItem.remove();
            else if (staticLogin) staticLogin.remove();

            const ul = document.createElement('ul');
            ul.className = 'navbar-nav ms-auto mb-2 mb-lg-0 align-items-lg-center';

            const name = document.createElement('span');
            name.className = 'navbar-text me-lg-3';
            name.textContent = (user.nickname || user.username || '회원') + ' 님';   // textContent: 닉네임에 HTML 이 들어 있어도 실행되지 않음
            ul.appendChild(makeItem(name));

            const logout = makeLink('로그아웃', '#');
            logout.addEventListener('click', async (e) => {
                e.preventDefault();
                try {
                    await fetch('/api/auth/logout', { method: 'POST' });
                } finally {
                    location.href = '/';
                }
            });
            ul.appendChild(makeItem(logout));
            collapse.appendChild(ul);
            return;
        }

        // 비로그인 상태
        const signup = makeLink('회원가입', '/signup.html?next=' + next);
        if (staticLogin && staticItem) {
            // 미리 넣어 둔 로그인 버튼 재사용: 돌아올 주소만 붙이고, 회원가입 링크를 바로 옆에 추가
            staticLogin.href = '/login.html?next=' + next;
            staticItem.insertAdjacentElement('afterend', makeItem(signup));
            return;
        }

        const ul = document.createElement('ul');
        ul.className = 'navbar-nav ms-auto mb-2 mb-lg-0 align-items-lg-center';
        ul.appendChild(makeItem(makeLink('로그인', '/login.html?next=' + next)));
        ul.appendChild(makeItem(signup));
        collapse.appendChild(ul);
    }

    const ready = fetchMe();
    window.FindMeAuth = { ready };

    function init() {
        ready.then(render);
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();