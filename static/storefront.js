(() => {
  const grid = document.querySelector("[data-product-grid]");
  if (!grid) return;

  const cards = Array.from(grid.querySelectorAll("[data-product-card]"));
  const search = document.querySelector("#product-search");
  const sort = document.querySelector("[data-sort-products]");
  const count = document.querySelector("[data-result-count]");
  const empty = document.querySelector("[data-filtered-empty]");
  const filters = Array.from(document.querySelectorAll("[data-category-filter]"));
  let activeCategory = "all";

  const categoryFor = (text) => {
    if (/\b(cable|charger|hub|power|dock|adapter|usb-c)\b/.test(text)) return "accessories";
    if (/\b(keyboard|webcam|mouse|headphones|microphone|monitor)\b/.test(text)) return "peripherals";
    return "workspace";
  };

  cards.forEach((card) => {
    const category = categoryFor(`${card.dataset.name} ${card.dataset.description}`);
    card.dataset.category = category;
    const label = card.querySelector("[data-product-category]");
    if (label) label.textContent = category;
  });

  const refresh = () => {
    const query = search ? search.value.trim().toLocaleLowerCase() : "";
    let visible = 0;

    cards.forEach((card) => {
      const matchesQuery = `${card.dataset.name} ${card.dataset.description}`.includes(query);
      const matchesCategory = activeCategory === "all" || card.dataset.category === activeCategory;
      card.hidden = !(matchesQuery && matchesCategory);
      if (!card.hidden) visible += 1;
    });

    if (count) count.textContent = `${visible} ${visible === 1 ? "product" : "products"}`;
    if (empty) empty.hidden = visible !== 0;
  };

  if (search) search.addEventListener("input", refresh);
  filters.forEach((button) => {
    button.addEventListener("click", () => {
      activeCategory = button.dataset.categoryFilter;
      filters.forEach((filter) => {
        const selected = filter === button;
        filter.classList.toggle("is-active", selected);
        filter.setAttribute("aria-pressed", String(selected));
      });
      refresh();
    });
  });

  if (sort) {
    sort.addEventListener("change", () => {
      const compare = {
        "price-low": (a, b) => Number(a.dataset.price) - Number(b.dataset.price),
        "price-high": (a, b) => Number(b.dataset.price) - Number(a.dataset.price),
        name: (a, b) => a.dataset.name.localeCompare(b.dataset.name),
      }[sort.value];
      const ordered = compare ? cards.slice().sort(compare) : cards;
      ordered.forEach((card) => grid.appendChild(card));
    });
  }

  refresh();
})();
