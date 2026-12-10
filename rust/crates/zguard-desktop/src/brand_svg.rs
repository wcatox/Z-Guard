// Pure SVG brand assets matching the reference PNGs at full icon bounds for HD/FHD/2K/4K.

#[allow(dead_code)]
pub const LOGO_ZGUARD_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <defs>
    <clipPath id="globe">
      <circle cx="512" cy="512" r="456"/>
    </clipPath>
  </defs>
  <!-- Dark obsidian globe -->
  <circle cx="512" cy="512" r="456" fill="#10151A"/>
  <!-- Subtle globe grid -->
  <g clip-path="url(#globe)" fill="none" stroke="#1A2C25" stroke-width="5.5">
    <line x1="512" y1="56" x2="512" y2="968"/>
    <path d="M 512 56 Q 270 512 512 968"/>
    <path d="M 512 56 Q 754 512 512 968"/>
    <path d="M 512 56 Q 60 512 512 968"/>
    <path d="M 512 56 Q 964 512 512 968"/>
    <line x1="56" y1="512" x2="968" y2="512"/>
    <path d="M 72 308 Q 512 378 952 308"/>
    <path d="M 72 716 Q 512 646 952 716"/>
  </g>
  <!-- Left backside ribbon fold -->
  <path d="M 78 338 C 36 378, 34 445, 72 478 L 104 422 Z" fill="#009850"/>
  <!-- Upper front emerald ribbon -->
  <path d="M 48 364 C 138 148, 520 120, 778 232 L 728 338 C 505 232, 175 268, 74 444 C 46 420, 42 390, 48 364 Z" fill="#00E275"/>
  <path d="M 628 182 L 778 232 L 728 338 L 605 282 Z" fill="#00B55E"/>
  <path d="M 60 404 C 156 208, 512 176, 754 286" fill="none" stroke="#FFFFFF" stroke-width="16" stroke-linecap="round"/>
  <!-- Right-bottom backside ribbon fold -->
  <path d="M 946 544 C 986 588, 982 678, 922 728 L 902 642 Z" fill="#009850"/>
  <!-- Lower front emerald ribbon -->
  <path d="M 255 688 C 480 792, 795 752, 954 574 C 974 612, 972 676, 938 712 C 770 874, 465 910, 200 818 Z" fill="#00E275"/>
  <path d="M 255 688 L 368 730 L 328 852 L 200 818 Z" fill="#00B55E"/>
  <path d="M 230 755 C 472 850, 785 812, 954 640" fill="none" stroke="#FFFFFF" stroke-width="16" stroke-linecap="round"/>
  <!-- Top-right & bottom-left underside ribbon folds -->
  <path d="M 636 80 C 708 58, 774 86, 804 148 L 714 146 Z" fill="#009850"/>
  <path d="M 148 776 C 148 872, 234 942, 344 926 L 266 868 Z" fill="#009850"/>
  <!-- Main front Z diagonal ribbon -->
  <path d="M 652 80 C 718 70, 742 128, 672 204 C 538 358, 326 538, 174 714 C 132 762, 134 832, 186 878 C 226 914, 278 906, 286 862 C 266 802, 316 728, 434 610 C 578 466, 718 332, 806 232 C 844 188, 818 106, 738 82 Z" fill="#00E676"/>
  <path d="M 218 886 C 178 824, 204 756, 272 688 C 414 548, 594 374, 734 218" fill="none" stroke="#FFFFFF" stroke-width="16" stroke-linecap="round"/>
  <circle cx="750" cy="200" r="24" fill="#00E676" stroke="#FFFFFF" stroke-width="13"/>
</svg>"##;

#[allow(dead_code)]
pub const TRAY_ON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <circle cx="512" cy="512" r="506" fill="#0F141A" stroke="#222D36" stroke-width="12"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#00E676" stroke-width="76" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#00E676" stroke-width="76" stroke-linejoin="round"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linejoin="round"/>
  <circle cx="619" cy="139" r="44" fill="#00E676"/>
</svg>"##;

#[allow(dead_code)]
pub const TRAY_OFF_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <circle cx="512" cy="512" r="506" fill="#0F141A" stroke="#222D36" stroke-width="12"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#4F6570" stroke-width="76" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#4F6570" stroke-width="76" stroke-linejoin="round"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linejoin="round"/>
  <!-- Clean break + red cuffs across center of Z diagonal -->
  <line x1="545" y1="486" x2="479" y2="538" stroke="#0F141A" stroke-width="86" stroke-linecap="butt"/>
  <line x1="542" y1="488" x2="569" y2="467" stroke="#E54843" stroke-width="76" stroke-linecap="butt"/>
  <line x1="482" y1="536" x2="455" y2="557" stroke="#E54843" stroke-width="76" stroke-linecap="butt"/>
  <circle cx="619" cy="139" r="44" fill="#E54843"/>
</svg>"##;

#[allow(dead_code)]
pub const TRAY_WAIT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
  <circle cx="512" cy="512" r="506" fill="#0F141A" stroke="#222D36" stroke-width="12"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#4F6570" stroke-width="76" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#E09F24" stroke-width="76" stroke-linejoin="round"/>
  <path d="M 706 176 A 388 388 0 1 1 367 152" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linecap="round"/>
  <path d="M 149 374 L 688 374 L 336 650 L 875 650" fill="none" stroke="#FFFFFF" stroke-width="22" stroke-linejoin="round"/>
  <circle cx="619" cy="139" r="44" fill="#E09F24"/>
</svg>"##;
