T = {
    "base.html": """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#f6f7f4">
  <title>{% block title %}SecureShop | Thoughtful tech for your everyday{% endblock %}</title>
  <link rel="stylesheet" href="{{url_for('static', filename='storefront.css')}}">
  <script src="{{url_for('static', filename='storefront.js')}}" defer></script>
</head>
<body>
  <header class="site-header">
    <nav class="nav-shell" aria-label="Main navigation">
      <a class="brand" href="/" aria-label="SecureShop home"><img class="brand-mark-image" src="{{url_for('static', filename='safe-shop-mark.png')}}" alt=""><span>secure<span class="brand-accent">shop</span></span></a>
      <div class="nav-links">
        <a href="/">Shop</a>
        <a href="/cart">Cart</a>
        {% if me() %}<a href="/account">Account</a>{% if me()['role']=='admin' %}<a href="/admin">Admin</a>{% endif %}
        <form method="post" action="/logout" class="nav-form"><input type="hidden" name=csrf value="{{csrf()}}"><button class="nav-logout" type="submit">Log out</button></form>
        {% else %}<a href="/login">Log in</a><a class="nav-cta" href="/register">Create account</a>{% endif %}
      </div>
    </nav>
  </header>
  <main class="page-shell">
    {% for m in get_flashed_messages() %}<div class="flash-message" role="status">{{m}}</div>{% endfor %}
    {% block b %}{% endblock %}
  </main>
  <footer class="site-footer"><div class="footer-inner"><a class="brand footer-brand" href="/" aria-label="SecureShop home"><img class="brand-mark-image" src="{{url_for('static', filename='safe-shop-mark.png')}}" alt=""><span>secure<span class="brand-accent">shop</span></span></a><p>Thoughtful tech. Secure checkout. A better everyday.</p><span>&copy; SecureShop</span></div></footer>
  <a class="whatsapp-fab" href="https://wa.me/201501052005?text=Hello%2C%20I%20need%20help%20with%20SecureShop." target="_blank" rel="noopener noreferrer" aria-label="Contact SecureShop on WhatsApp"><img src="{{url_for('static', filename='whatsapp.svg')}}" alt="" width="28" height="28"></a>
</body>
</html>""",
    "index.html": """{% extends 'base.html' %}
{% block title %}Shop tech essentials | SecureShop{% endblock %}
{% block b %}
<section class="hero">
  <div class="hero-copy">
    <span class="eyebrow"><span class="eyebrow-dot"></span>THE EVERYDAY TECH EDIT</span>
    <h1>Better tools.<br><span>Better everyday.</span></h1>
    <p>Thoughtful essentials for your desk, your work, and everywhere in between.</p>
    <a class="button button-dark hero-button" href="#catalogue">Explore the collection <span aria-hidden="true">&rarr;</span></a>
    <div class="hero-note"><span class="hero-note-mark">S</span><span>Picked with purpose<br><strong>Made for everyday use</strong></span></div>
  </div>
  <div class="hero-art" aria-hidden="true">
    <div class="hero-orbit orbit-one"></div><div class="hero-orbit orbit-two"></div>
    <div class="hero-device device-screen"><span></span><i></i></div>
    <div class="hero-device device-keyboard"><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span><span></span></div>
    <div class="hero-device device-mouse"></div><div class="hero-spark spark-one"></div><div class="hero-spark spark-two"></div>
    <div class="hero-art-label">A little better,<br>every single day.</div>
  </div>
</section>
<section class="benefit-row" aria-label="Shopping benefits">
  <div><span class="benefit-icon">01</span><span><strong>Thoughtful essentials</strong><small>Useful by design</small></span></div>
  <div><span class="benefit-icon">02</span><span><strong>Secure shopping</strong><small>Your details stay protected</small></span></div>
  <div><span class="benefit-icon">03</span><span><strong>Easy to explore</strong><small>Find your next favourite</small></span></div>
</section>
<section class="catalogue-section" id="catalogue">
  <div class="section-heading">
    <div><span class="eyebrow">THE COLLECTION</span><h2>Small upgrades. <span>Big difference.</span></h2><p>Useful gear for a more considered setup.</p></div>
    <span class="result-count" data-result-count aria-live="polite">{{products|length}} products</span>
  </div>
  <form class="catalogue-search" role="search" action="/" method="get">
    <label class="search-box"><span class="search-icon" aria-hidden="true"></span><input id="product-search" name="q" value="{{q}}" placeholder="Search products..." maxlength="50" aria-label="Search products"><button type="submit">Search</button></label>
  </form>
  <div class="catalogue-toolbar">
    <div class="category-filters" role="group" aria-label="Filter by category">
      <button class="filter-chip is-active" type="button" data-category-filter="all" aria-pressed="true">Everything</button>
      <button class="filter-chip" type="button" data-category-filter="workspace" aria-pressed="false">Workspace</button>
      <button class="filter-chip" type="button" data-category-filter="peripherals" aria-pressed="false">Peripherals</button>
      <button class="filter-chip" type="button" data-category-filter="accessories" aria-pressed="false">Accessories</button>
    </div>
    <label class="sort-control">Sort by
      <select data-sort-products aria-label="Sort products">
        <option value="featured">Featured</option><option value="price-low">Price: low to high</option>
        <option value="price-high">Price: high to low</option><option value="name">Name: A to Z</option>
      </select>
    </label>
  </div>
  <div class="product-grid" data-product-grid>
    {% for p in products %}
    <article class="product-card" data-product-card data-name="{{p['name']|lower}}" data-description="{{p['descr']|lower}}" data-price="{{p['price']}}">
      <a class="product-art" href="/product/{{p['id']}}" aria-label="View {{p['name']}}">
        <img src="{{url_for('static', filename='products/' ~ (p['name']|product_image))}}" alt="" loading="lazy" decoding="async">
        <span class="product-art-caption">SECURESHOP / ESSENTIALS</span>
      </a>
      <div class="product-info">
        <div class="product-meta"><span class="product-category" data-product-category>Essentials</span>{% if p['stock'] < 5 %}<span class="stock-note">Almost gone</span>{% endif %}</div>
        <h3><a href="/product/{{p['id']}}">{{p['name']}}</a></h3>
        <p class="product-description">{{p['descr']}}</p>
        <div class="product-purchase"><strong class="product-price">{{p['price']|money}}</strong>
          <form method="post" action="/cart/set"><input type="hidden" name=csrf value="{{csrf()}}"><input type="hidden" name="pid" value="{{p['id']}}"><input type="hidden" name="qty" value="1"><button class="add-button" type="submit" aria-label="Add {{p['name']}} to cart">+</button></form>
        </div>
      </div>
    </article>
    {% else %}
    <div class="empty-state"><span class="empty-state-mark">S</span><h3>No products just yet</h3><p>Check back soon for something good.</p></div>
    {% endfor %}
  </div>
  <div class="empty-state filtered-empty" data-filtered-empty hidden><span class="empty-state-mark">?</span><h3>No matches found</h3><p>Try a different search or category.</p></div>
</section>
<section class="newsletter-panel">
  <div><span class="eyebrow">A GOOD NOTE, NOW AND THEN</span><h2>Good things, <span>in your inbox.</span></h2><p>Sign up for occasional updates and a welcome coupon.</p></div>
  <form method="post" action="/newsletter" class="newsletter-form"><input type="hidden" name=csrf value="{{csrf()}}"><label class="visually-hidden" for="newsletter-email">Your email address</label><input id="newsletter-email" name="email" type="email" required placeholder="Your email address"><button class="button button-dark" type="submit">Get my coupon <span aria-hidden="true">&rarr;</span></button></form>
</section>
{% endblock %}""",
    "product.html": """{% extends 'base.html' %}
{% block title %}{{p['name']}} | SecureShop{% endblock %}
{% block b %}
<nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/">Shop</a><span>/</span><span>{{p['name']}}</span></nav>
<section class="detail-layout">
  <div class="detail-art"><img class="detail-photo" src="{{url_for('static', filename='products/' ~ (p['name']|product_image))}}" alt="{{p['name']}}" decoding="async"><span class="detail-art-label">SECURESHOP / ESSENTIALS</span></div>
  <div class="detail-copy"><span class="eyebrow">THOUGHTFUL EVERYDAY TECH</span><h1>{{p['name']}}</h1><p class="detail-description">{{p['descr']}}</p><p class="detail-price">{{p['price']|money}}</p><p class="availability"><span class="availability-dot"></span>{% if p['stock'] %}In stock &mdash; {{p['stock']}} available{% else %}Currently out of stock{% endif %}</p>
    <form method="post" action="/cart/set" class="detail-add-form"><input type="hidden" name=csrf value="{{csrf()}}"><input type="hidden" name="pid" value="{{p['id']}}"><label for="quantity">Quantity</label><input id="quantity" type="number" name="qty" value="1" min="0" max="10"><button class="button button-dark" type="submit" {% if not p['stock'] %}disabled{% endif %}>Add to cart <span aria-hidden="true">&rarr;</span></button></form>
    <a class="back-link" href="/">&larr; Back to the collection</a>
  </div>
</section>
{% endblock %}""",
    "cart.html": """{% extends 'base.html' %}{% block title %}Your cart | SecureShop{% endblock %}{% block b %}
<section class="standard-page"><span class="eyebrow">YOUR PICKS</span><h1>Your cart</h1>{% if items %}
<div class="cart-layout"><div class="cart-list"><table><thead><tr><th>Item</th><th>Quantity</th><th>Subtotal</th></tr></thead><tbody>{% for p,q in items %}<tr><td><a href="/product/{{p['id']}}">{{p['name']}}</a><small>{{p['price']|money}} each</small></td><td><form method="post" action="/cart/set" class="quantity-form"><input type="hidden" name=csrf value="{{csrf()}}"><input type="hidden" name="pid" value="{{p['id']}}"><input type="number" name="qty" value="{{q}}" min="0" max="10" aria-label="Quantity for {{p['name']}}"><button type="submit">Update</button></form></td><td>{{(p['price']*q)|money}}</td></tr>{% endfor %}</tbody></table><p class="cart-hint">Set quantity to 0 to remove an item.</p></div>
<aside class="cart-summary"><span class="eyebrow">ORDER SUMMARY</span><div class="summary-line"><span>Subtotal</span><strong>{{total|money}}</strong></div><p class="summary-note">Any applicable coupon will be applied at checkout.</p><form method="post" action="/checkout" class="checkout-form"><input type="hidden" name=csrf value="{{csrf()}}"><label for="coupon">Coupon code</label><input id="coupon" name="coupon" placeholder="Enter code"><button class="button button-dark" type="submit">Pay with store credit <span aria-hidden="true">&rarr;</span></button></form></aside></div>
{% else %}<div class="empty-state cart-empty"><span class="empty-state-mark">S</span><h2>Your cart is ready for something good.</h2><p>Explore the collection and find your everyday essential.</p><a class="button button-dark" href="/">Browse products <span aria-hidden="true">&rarr;</span></a></div>{% endif %}</section>{% endblock %}""",
    "order.html": """{% extends 'base.html' %}{% block title %}Order confirmed | SecureShop{% endblock %}{% block b %}<section class="standard-page"><div class="confirmation-mark">&#10003;</div><span class="eyebrow">THANK YOU FOR YOUR ORDER</span><h1>Order #{{o['id']}} confirmed</h1><p class="page-intro">Your order is in. Here is a summary for your records.</p><div class="order-list">{% for i in items %}<div class="order-line"><span>{{i['name']}} <small>&times;{{i['qty']}}</small></span><strong>{{i['price']|money}}</strong></div>{% endfor %}<div class="order-total"><span>Paid</span><strong>{{o['total']|money}}</strong></div></div></section>{% endblock %}""",
    "account.html": """{% extends 'base.html' %}{% block title %}My account | SecureShop{% endblock %}{% block b %}<section class="standard-page"><span class="eyebrow">YOUR SPACE</span><h1>My account</h1>{% if naive %}<p class="page-intro">Hello {{safe_name}}</p>{% else %}<p class="page-intro">Hello {{me()['name']}}</p>{% endif %}<div class="account-card"><p><strong>Email</strong><span>{{me()['email']}}</span></p><p><strong>Store credit</strong><span>{{me()['credit']|money}}</span></p></div><form method="post" class="profile-form"><input type="hidden" name=csrf value="{{csrf()}}"><label for="account-name">Display name</label><div class="inline-form"><input id="account-name" name="name" value="{{me()['name']}}" maxlength="60"><button class="button button-dark" type="submit">Update name</button></div></form><h3>Orders</h3>{% for o in orders %}<p class="account-order"><a href="/order/{{o['id']}}">Order #{{o['id']}}</a><span>{{o['total']|money}}</span></p>{% else %}<p class="page-intro">No orders yet.</p>{% endfor %}{% endblock %}""",
    "login.html": """{% extends 'base.html' %}{% block title %}Log in | SecureShop{% endblock %}{% block b %}<section class="auth-card"><span class="eyebrow">WELCOME BACK</span><h1>Log in</h1><p>Good to see you again.</p><form method="post" class="stacked-form"><input type="hidden" name=csrf value="{{csrf()}}"><label for="login-email">Email</label><input id="login-email" name="email" type="email" required autocomplete="email" placeholder="you@example.com"><label for="login-password">Password</label><input id="login-password" name="password" type="password" required autocomplete="current-password" placeholder="Your password"><button class="button button-dark" type="submit">Log in <span aria-hidden="true">&rarr;</span></button></form><p class="auth-footnote">New to SecureShop? <a href="/register">Create an account</a></p></section>{% endblock %}""",
    "register.html": """{% extends 'base.html' %}{% block title %}Create account | SecureShop{% endblock %}{% block b %}<section class="auth-card"><span class="eyebrow">A BETTER EVERYDAY STARTS HERE</span><h1>Create your account</h1><p>Join us and keep your essentials in one place.</p><form method="post" class="stacked-form"><input type="hidden" name=csrf value="{{csrf()}}"><label for="register-email">Email</label><input id="register-email" name="email" type="email" required autocomplete="email" placeholder="you@example.com"><label for="register-name">Name</label><input id="register-name" name="name" required maxlength="60" autocomplete="name" placeholder="Your name"><label for="register-password">Password</label><input id="register-password" name="password" type="password" required minlength="10" autocomplete="new-password" placeholder="10+ characters, letters and digits"><button class="button button-dark" type="submit">Create account <span aria-hidden="true">&rarr;</span></button></form><p class="auth-footnote">Already have an account? <a href="/login">Log in</a></p></section>{% endblock %}""",
    "error.html": """{% extends 'base.html' %}{% block title %}Something went wrong | SecureShop{% endblock %}{% block b %}<section class="standard-page error-page"><span class="eyebrow">A QUICK DETOUR</span><h1>Error {{e.code}}</h1><p class="page-intro">{{e.description}}</p><a class="button button-dark" href="/">Back to the shop <span aria-hidden="true">&rarr;</span></a></section>{% endblock %}""",
    "admin.html": """{% extends 'base.html' %}{% block title %}Admin | SecureShop{% endblock %}{% block b %}<section class="standard-page admin-page"><span class="eyebrow">STORE MANAGEMENT</span><h1>Admin</h1><h3>Users</h3><div class="admin-table"><table>{% for u in users %}<tr><td>{{u['email']}}</td><td>{{u['role']}}</td><td><form method="post" action="/admin/user/{{u['id']}}/delete"><input type="hidden" name=csrf value="{{csrf()}}"><button class="text-button" type="submit">Delete</button></form></td></tr>{% endfor %}</table></div><h3>Add product</h3><form method="post" action="/admin/product" class="admin-form"><input type="hidden" name=csrf value="{{csrf()}}"><input name="name" placeholder="Name"><input name="descr" placeholder="Description"><input name="price" type="number" placeholder="Price (cents)"><input name="stock" type="number" placeholder="Stock"><button class="button button-dark" type="submit">Add product</button></form><h3>Products</h3>{% for p in products %}<p class="admin-row">{{p['name']}} <span>{{p['price']|money}} &middot; {{p['stock']}} in stock</span></p>{% endfor %}<h3>Coupons</h3>{% for c in coupons %}<p class="admin-row">{{c['code']}} <span>{{c['pct']}}% off &middot; {{c['uses_left']}} uses</span></p>{% endfor %}<form method="post" action="/admin/coupon" class="admin-form"><input type="hidden" name=csrf value="{{csrf()}}"><input name="code" placeholder="Coupon code"><input name="pct" type="number" placeholder="Discount %"><input name="uses" type="number" placeholder="Uses"><button class="button button-dark" type="submit">Save coupon</button></form>{% endblock %}""",
}
