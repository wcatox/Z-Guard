// Pure SVG brand assets matching the reference PNGs at full icon bounds for HD/FHD/2K/4K.

#[allow(dead_code)]
pub const LOGO_ZGUARD_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <defs>
    <!-- Общий силуэт (1-в-1 как у иконки 3) -->
    <clipPath id="z-silhouette">
      <path
        d="M 420,109
           C 625,109 815,146 892,210
           C 934,245 944,282 944,322
           C 944,412 882,484 768,532
           C 655,580 480,620 348,668
           C 438,698 545,710 645,706
           C 718,703 754,688 770,664
           C 788,636 814,624 844,624
           C 898,624 928,672 928,735
           C 928,832 862,884 745,900
           C 652,912 558,914 465,914
           C 265,914 138,886 98,818
           C 82,791 79,758 79,722
           C 79,618 148,540 278,488
           C 418,432 630,398 750,336
           C 648,314 532,308 438,318
           C 342,328 295,352 280,382
           C 265,412 240,439 214,439
           C 150,439 102,346 102,252
           C 102,158 178,109 420,109 Z"
      />
    </clipPath>

    <!-- Верхняя внутренняя плоскость -->
    <linearGradient id="top-inner-grad" x1="200" y1="160" x2="660" y2="350" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#14171B" />
      <stop offset="65%" stop-color="#0C0E11" />
      <stop offset="100%" stop-color="#0B0D10" />
    </linearGradient>

    <!-- Правая объёмная 3D-грань -->
    <linearGradient id="right-wall-grad" x1="875" y1="170" x2="860" y2="520" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#262B32" />
      <stop offset="45%" stop-color="#14181C" />
      <stop offset="100%" stop-color="#040507" />
    </linearGradient>

    <!-- Объёмная диагональ и нижний левый 3D-изгиб (бесшовный переход) -->
    <linearGradient id="left-bend-grad" x1="520" y1="400" x2="180" y2="870" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0B0D10" />
      <stop offset="28%" stop-color="#1B1F25" />
      <stop offset="52%" stop-color="#272C33" />
      <stop offset="76%" stop-color="#0D1013" />
      <stop offset="94%" stop-color="#020304" />
    </linearGradient>

    <!-- Нижняя внутренняя плоскость -->
    <linearGradient id="bottom-cavity-grad" x1="330" y1="740" x2="870" y2="760" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#040506" />
      <stop offset="40%" stop-color="#090B0E" />
      <stop offset="100%" stop-color="#121519" />
    </linearGradient>
  </defs>

  <g clip-path="url(#z-silhouette)">
    <!-- Базовая подложка -->
    <rect x="0" y="0" width="1024" height="1024" fill="url(#top-inner-grad)" />

    <!-- Правая объёмная грань (край спрятан под зелёной лентой) -->
    <path
      d="M 620,90 L 960,90 L 960,570 L 660,570
         C 770,480 822,420 822,342
         C 822,225 745,145 620,90 Z"
      fill="url(#right-wall-grad)"
    />

    <!-- Диагональ и нижний левый 3D-изгиб (край спрятан под зелёной лентой) -->
    <path
      d="M 750,336 L 822,342
         C 822,420 770,478 672,518
         C 555,565 415,604 332,650
         C 290,676 280,714 282,756
         C 288,834 365,882 510,890
         L 620,895 L 620,940 L 50,940 L 50,336 Z"
      fill="url(#left-bend-grad)"
    />

    <!-- Нижняя внутренняя грань (все края спрятаны под зелёной лентой) -->
    <path
      d="M 332,650
         C 290,676 280,714 282,756
         C 288,834 365,882 510,890
         C 665,898 815,885 880,835
         C 910,810 912,774 910,735
         C 908,680 882,636 844,636
         L 765,664 L 700,640 L 332,640 Z"
      fill="url(#bottom-cavity-grad)"
    />

    <!-- Цельная передняя неоново-зелёная лента (переменная толщина, без торчащих концов) -->
    <path
      d="M 282,378
         C 268,416 242,443 214,443
         C 146,443 98,348 98,252
         C 98,154 176,105 420,105
         C 590,105 718,136 785,198
         C 830,240 848,286 848,342
         C 848,432 790,498 690,545
         C 595,592 455,630 348,668
         C 322,682 305,712 307,752
         C 312,818 380,858 510,865
         C 655,873 792,860 852,816
         C 884,792 890,762 888,728
         C 885,682 864,650 832,650
         C 806,650 784,660 770,676
         L 766,664
         C 786,634 812,620 844,620
         C 902,620 932,670 932,735
         C 932,836 864,888 745,904
         C 665,915 585,918 505,914
         C 365,906 270,862 258,765
         C 252,714 268,666 318,630
         C 392,576 535,535 655,488
         C 752,450 798,402 798,342
         C 798,292 782,250 742,216
         C 680,164 565,155 420,155
         C 215,155 142,188 142,255
         C 142,332 180,410 218,412
         C 242,413 262,398 274,378 Z"
      fill="#10DC42"
    />
  </g>
</svg>"##;

#[allow(dead_code)]
pub const LOGO_SIMPLE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <path
    d="M 420,109
       C 625,109 815,146 892,210
       C 934,245 944,282 944,322
       C 944,412 882,484 768,532
       C 655,580 480,620 348,668
       C 438,698 545,710 645,706
       C 718,703 754,688 770,664
       C 788,636 814,624 844,624
       C 898,624 928,672 928,735
       C 928,832 862,884 745,900
       C 652,912 558,914 465,914
       C 265,914 138,886 98,818
       C 82,791 79,758 79,722
       C 79,618 148,540 278,488
       C 418,432 630,398 750,336
       C 648,314 532,308 438,318
       C 342,328 295,352 280,382
       C 265,412 240,439 214,439
       C 150,439 102,346 102,252
       C 102,158 178,109 420,109 Z"
    fill="#E6E8EB"
  />
</svg>"##;

#[allow(dead_code)]
pub const LOGO_MONO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <circle cx="512" cy="512" r="456" stroke="#FFFFFF" stroke-width="40" opacity="0.9"/>
  <g stroke="#FFFFFF" stroke-width="10" opacity="0.18" fill="none">
    <line x1="512" y1="56" x2="512" y2="968"/>
    <line x1="56" y1="512" x2="968" y2="512"/>
    <path d="M 512 56 Q 270 512 512 968"/>
    <path d="M 512 56 Q 754 512 512 968"/>
  </g>
  <g fill="#FFFFFF" opacity="0.45">
    <path d="M 78 338 C 36 378, 34 445, 72 478 L 104 422 Z"/>
    <path d="M 946 544 C 986 588, 982 678, 922 728 L 902 642 Z"/>
    <path d="M 636 80 C 708 58, 774 86, 804 148 L 714 146 Z"/>
    <path d="M 148 776 C 148 872, 234 942, 344 926 L 266 868 Z"/>
  </g>
  <path d="M 48 364 C 138 148, 520 120, 778 232 L 728 338 C 505 232, 175 268, 74 444 C 46 420, 42 390, 48 364 Z" fill="#FFFFFF" opacity="0.84"/>
  <path d="M 628 182 L 778 232 L 728 338 L 605 282 Z" fill="#FFFFFF" opacity="0.58"/>
  <path d="M 255 688 C 480 792, 795 752, 954 574 C 974 612, 972 676, 938 712 C 770 874, 465 910, 200 818 Z" fill="#FFFFFF" opacity="0.84"/>
  <path d="M 255 688 L 368 730 L 328 852 L 200 818 Z" fill="#FFFFFF" opacity="0.58"/>
  <path d="M 652 80 C 718 70, 742 128, 672 204 C 538 358, 326 538, 174 714 C 132 762, 134 832, 186 878 C 226 914, 278 906, 286 862 C 266 802, 316 728, 434 610 C 578 466, 718 332, 806 232 C 844 188, 818 106, 738 82 Z" fill="#FFFFFF"/>
  <circle cx="750" cy="200" r="24" fill="#FFFFFF"/>
</svg>"##;

#[allow(dead_code)]
pub const TRAY_ON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <polygon
    points="117,160 928,160 388,736 754,736 706,608 907,608 907,864 96,864 636,288 270,288 318,416 117,416"
    fill="#2AD67E"
    stroke="#131619"
    stroke-width="64"
    stroke-linejoin="round"
  />
</svg>"##;

#[allow(dead_code)]
pub const TRAY_OFF_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <g fill="#E55C58" stroke="#131619" stroke-width="64" stroke-linejoin="round">
    <!-- Верхняя часть -->
    <polygon points="117,160 928,160 715,288 270,288 318,416 117,416" />
    <!-- Нижняя часть -->
    <polygon points="907,864 96,864 309,736 754,736 706,608 907,608" />
  </g>
</svg>"##;

#[allow(dead_code)]
pub const TRAY_WAIT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" fill="none">
  <polygon
    points="117,160 928,160 388,736 754,736 706,608 907,608 907,864 96,864 636,288 270,288 318,416 117,416"
    fill="#E5A93C"
    stroke="#131619"
    stroke-width="64"
    stroke-linejoin="round"
  />
</svg>"##;
