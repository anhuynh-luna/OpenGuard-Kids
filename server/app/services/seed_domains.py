"""Bộ dữ liệu seed >= 200 tên miền an toàn chia 6 nhóm cho OGK.

TUÂN THỦ CẤM 4:
- Tuyệt đối KHÔNG chứa bất kỳ tên miền người lớn/nhạy cảm (NSFW/adult) thật nào.
- Nhóm `inappropriate` chỉ sử dụng tên miền mô phỏng trung tính (`*.example`, `*.test`).
- Các tên miền NT6 (`tongdai111.vn`, cổng trường học, cơ quan bảo vệ trẻ em) được gắn cờ
  `is_permanent_allow=True`.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from server.app.core.constants import NT6_PERMANENT_ALLOWLIST
from server.app.models.policy import DomainCatalog


@dataclass(frozen=True)
class DomainSeedEntry:
    domain: str
    category: str
    description: str
    is_permanent_allow: bool = False


def _build_seed_catalog() -> list[DomainSeedEntry]:
    entries: list[DomainSeedEntry] = []

    # 1. EDUCATION (55 tên miền — bao gồm đầy đủ nhóm NT6 miễn chặn vĩnh viễn)
    education_items: list[tuple[str, str]] = [
        ("tongdai111.vn", "Tổng đài quốc gia bảo vệ trẻ em 111 (NT6)"),
        ("moet.gov.vn", "Bộ Giáo dục và Đào tạo (NT6)"),
        ("chinhphu.vn", "Cổng thông tin điện tử Chính phủ (NT6)"),
        ("moh.gov.vn", "Bộ Y tế — thông tin sức khỏe & khẩn cấp (NT6)"),
        ("bocongan.gov.vn", "Bộ Công an — hỗ trợ an toàn & khẩn cấp (NT6)"),
        ("treem.gov.vn", "Cục Trẻ em — quyền và bảo vệ trẻ em (NT6)"),
        ("canhbaothientai.vn", "Cảnh báo thiên tai và cứu hộ (NT6)"),
        ("vnedu.vn", "Cổng thông tin liên lạc trường học vnEdu (NT6)"),
        ("smas.edu.vn", "Hệ thống quản lý học tập trường học SMAS (NT6)"),
        ("olm.vn", "Nền tảng học trực tuyến phổ thông OLM (NT6)"),
        ("vio.edu.vn", "Đấu trường toán học VioEdu"),
        ("khanacademy.org", "Học viện trực tuyến miễn phí Khan Academy"),
        ("wikipedia.org", "Bách khoa toàn thư mở Wikipedia"),
        ("duolingo.com", "Học ngoại ngữ tương tác Duolingo"),
        ("scratch.mit.edu", "Lập trình kéo thả cho trẻ em Scratch"),
        ("code.org", "Học khoa học máy tính cơ bản Code.org"),
        ("coursera.org", "Nền tảng khóa học trực tuyến Coursera"),
        ("edx.org", "Nền tảng học liệu đại học mở edX"),
        ("hocmai.vn", "Hệ thống học trực tuyến phổ thông HOCMAI"),
        ("vietjack.com", "Tài liệu học tập và bài giảng phổ thông"),
        ("loigiaihay.com", "Hướng dẫn giải bài tập phổ thông"),
        ("vuihoc.vn", "Nền tảng học tập cho học sinh tiểu học & THCS"),
        ("ioe.vn", "Cuộc thi Olympic tiếng Anh trên Internet IOE"),
        ("violympic.vn", "Cuộc thi giải Toán qua Internet ViOlympic"),
        ("cambridge.org", "Từ điển và tài liệu học thuật Cambridge"),
        ("oxfordlearnersdictionaries.com", "Từ điển tiếng Anh cho người học Oxford"),
        ("britannica.com", "Bách khoa toàn thư Britannica"),
        ("ted.com", "Bài diễn thuyết giáo dục TED / TED-Ed"),
        ("nationalgeographic.com", "Khám phá khoa học và thiên nhiên"),
        ("nasa.gov", "Cơ quan Hàng không và Vũ trụ NASA"),
        ("wolframalpha.com", "Công cụ tính toán và tri thức khoa học"),
        ("geogebra.org", "Phần mềm học toán hình học và đại số"),
        ("desmos.com", "Máy tính đồ thị trực quan cho học sinh"),
        ("quizlet.com", "Thẻ ghi nhớ từ vựng và kiến thức Quizlet"),
        ("kahoot.it", "Trò chơi ôn tập kiến thức trên lớp"),
        ("canva.com", "Thiết kế bài thuyết trình và học tập"),
        ("typing.com", "Luyện gõ bàn phím 10 ngón cho học sinh"),
        ("abcya.com", "Trò chơi giáo dục tiểu học ABCya"),
        ("starfall.com", "Học đọc và toán tiếng Anh tiểu học"),
        ("pbskids.org", "Chương trình học vui cho thiếu nhi PBS Kids"),
        ("funbrain.com", "Sách đọc và toán vui cho học sinh"),
        ("coolmath4kids.com", "Học toán tương tác cho lứa tuổi tiểu học"),
        ("mathplayground.com", "Bài tập tư duy toán học trực quan"),
        ("sciencekids.co.nz", "Thí nghiệm và kiến thức khoa học cho trẻ"),
        ("kidshealth.org", "Kiến thức sức khỏe thân thiện với trẻ em"),
        ("vdict.com", "Từ điển Anh - Việt trực tuyến"),
        ("nlv.gov.vn", "Thư viện Quốc gia Việt Nam"),
        ("nxbgd.vn", "Nhà xuất bản Giáo dục Việt Nam"),
        ("tuyensinh247.com", "Học trực tuyến chương trình phổ thông"),
        ("hoc24.vn", "Cộng đồng hỏi đáp bài tập học sinh"),
        ("moon.vn", "Kho đề luyện tập trực tuyến"),
        ("monkeyjunior.vn", "Ứng dụng học đọc và ngoại ngữ cho trẻ"),
        ("kynaforkids.vn", "Khóa học kỹ năng và ngoại ngữ cho trẻ em"),
        ("w3schools.com", "Tài liệu học lập trình web cơ bản"),
        ("python.org", "Trang chủ ngôn ngữ lập trình Python"),
    ]
    for domain, desc in education_items:
        entries.append(
            DomainSeedEntry(
                domain=domain,
                category="education",
                description=desc,
                is_permanent_allow=domain in NT6_PERMANENT_ALLOWLIST,
            )
        )

    # 2. ENTERTAINMENT (35 tên miền — giải trí phù hợp lứa tuổi & truyền thông phổ thông)
    entertainment_items: list[tuple[str, str]] = [
        ("youtubekids.com", "Kênh video dành riêng cho thiếu nhi YouTube Kids"),
        ("youtube.com", "Nền tảng chia sẻ video YouTube"),
        ("popskids.vn", "Kênh hoạt hình và giáo dục thiếu nhi POPS Kids"),
        ("pops.vn", "Nền tảng giải trí số POPS"),
        ("vtv.vn", "Đài Truyền hình Việt Nam VTV"),
        ("vtvgo.vn", "Truyền hình trực tuyến VTVgo"),
        ("fptplay.vn", "Dịch vụ truyền hình và phim ảnh FPT Play"),
        ("vieon.vn", "Nền tảng phim và chương trình giải trí VieON"),
        ("nxbkimdong.com.vn", "Nhà xuất bản Kim Đồng — sách và truyện thiếu nhi"),
        ("nxbtre.com.vn", "Nhà xuất bản Trẻ — sách đọc phổ thông"),
        ("disneyplus.com", "Phim hoạt hình và gia đình Disney+"),
        ("netflix.com", "Dịch vụ xem phim trực tuyến Netflix"),
        ("spotify.com", "Nghe nhạc và podcast trực tuyến Spotify"),
        ("nhaccuatui.com", "Nghe nhạc trực tuyến NhacCuaTui"),
        ("zingmp3.vn", "Nghe nhạc trực tuyến Zing MP3"),
        ("cartoonnetwork.com", "Hoạt hình thiếu nhi Cartoon Network"),
        ("nick.com", "Chương trình giải trí thiếu nhi Nickelodeon"),
        ("lego.com", "Thế giới lắp ghép sáng tạo LEGO"),
        ("pokemon.com", "Thế giới nhân vật hoạt hình Pokemon"),
        ("pixar.com", "Hãng phim hoạt hình Pixar"),
        ("vimeo.com", "Nền tảng lưu trữ và chia sẻ video Vimeo"),
        ("soundcloud.com", "Nghe âm thanh và nhạc số SoundCloud"),
        ("twitch.tv", "Nền tảng phát sóng trực tiếp Twitch"),
        ("webtoons.com", "Truyện tranh kỹ thuật số Webtoon"),
        ("shueisha.co.jp", "Nhà xuất bản truyện tranh Nhật Bản"),
        ("crunchyroll.com", "Nền tảng xem phim hoạt hình Anime"),
        ("imdb.com", "Cơ sở dữ liệu thông tin phim ảnh IMDb"),
        ("rottentomatoes.com", "Đánh giá và xếp hạng phim ảnh"),
        ("goodreads.com", "Cộng đồng đánh giá và giới thiệu sách"),
        ("wattpad.com", "Nền tảng đọc và viết truyện trực tuyến"),
        ("deviantart.com", "Cộng đồng chia sẻ tranh vẽ và mỹ thuật"),
        ("behance.net", "Trưng bày tác phẩm thiết kế sáng tạo"),
        ("dribbble.com", "Cộng đồng thiết kế đồ họa và minh họa"),
        ("giphy.com", "Thư viện ảnh động GIF"),
        ("tenor.com", "Thư viện nhãn dán và ảnh động"),
    ]
    for domain, desc in entertainment_items:
        entries.append(DomainSeedEntry(domain=domain, category="entertainment", description=desc))

    # 3. SOCIAL (25 tên miền — mạng xã hội & nhắn tin công cộng)
    social_items: list[tuple[str, str]] = [
        ("facebook.com", "Mạng xã hội Facebook"),
        ("instagram.com", "Mạng xã hội chia sẻ hình ảnh Instagram"),
        ("tiktok.com", "Mạng xã hội video ngắn TikTok"),
        ("x.com", "Mạng xã hội X"),
        ("twitter.com", "Tên miền cũ của mạng xã hội X/Twitter"),
        ("snapchat.com", "Ứng dụng nhắn tin ảnh Snapchat"),
        ("threads.net", "Mạng xã hội hội thoại Threads"),
        ("pinterest.com", "Mạng xã hội bảng ý tưởng Pinterest"),
        ("reddit.com", "Diễn đàn cộng đồng Reddit"),
        ("tumblr.com", "Nền tảng blog xã hội Tumblr"),
        ("linkedin.com", "Mạng xã hội nghề nghiệp LinkedIn"),
        ("discord.com", "Nền tảng trò chuyện cộng đồng Discord"),
        ("telegram.org", "Ứng dụng nhắn tin Telegram"),
        ("whatsapp.com", "Ứng dụng nhắn tin WhatsApp"),
        ("messenger.com", "Nhắn tin trực tuyến Messenger"),
        ("zalo.me", "Nền tảng nhắn tin Zalo"),
        ("viber.com", "Ứng dụng gọi và nhắn tin Viber"),
        ("line.me", "Ứng dụng nhắn tin LINE"),
        ("wechat.com", "Ứng dụng nhắn tin WeChat"),
        ("skype.com", "Gọi video và nhắn tin Skype"),
        ("quora.com", "Mạng xã hội hỏi đáp Quora"),
        ("weibo.com", "Mạng xã hội Weibo"),
        ("vk.com", "Mạng xã hội VK"),
        ("mastodon.social", "Mạng xã hội liên kết Mastodon"),
        ("bsky.app", "Mạng xã hội Bluesky"),
    ]
    for domain, desc in social_items:
        entries.append(DomainSeedEntry(domain=domain, category="social", description=desc))

    # 4. GAMES (30 tên miền — trò chơi trực tuyến & nền tảng game)
    games_items: list[tuple[str, str]] = [
        ("roblox.com", "Nền tảng trò chơi trực tuyến Roblox"),
        ("minecraft.net", "Trò chơi xây dựng sáng tạo Minecraft"),
        ("steampowered.com", "Cửa hàng và nền tảng game Steam"),
        ("epicgames.com", "Nền tảng phát hành trò chơi Epic Games"),
        ("ea.com", "Nhà phát hành trò chơi Electronic Arts"),
        ("ubisoft.com", "Nhà phát hành trò chơi Ubisoft"),
        ("blizzard.com", "Nhà phát hành trò chơi Blizzard"),
        ("riotgames.com", "Nhà phát hành trò chơi Riot Games"),
        ("garena.vn", "Nền tảng trò chơi trực tuyến Garena Việt Nam"),
        ("vnggames.com", "Cổng trò chơi VNGGames"),
        ("zingplay.com", "Cổng trò chơi giải trí ZingPlay"),
        ("poki.com", "Cổng trò chơi trình duyệt Poki"),
        ("crazygames.com", "Cổng trò chơi trình duyệt CrazyGames"),
        ("miniclip.com", "Cổng trò chơi trực tuyến Miniclip"),
        ("friv.com", "Cổng trò chơi trình duyệt Friv"),
        ("y8.com", "Cổng trò chơi trình duyệt Y8"),
        ("addictinggames.com", "Cổng trò chơi trực tuyến AddictingGames"),
        ("itch.io", "Nền tảng trò chơi độc lập itch.io"),
        ("chess.com", "Chơi cờ vua trực tuyến Chess.com"),
        ("lichess.org", "Cờ vua trực tuyến mã nguồn mở Lichess"),
        ("nitrome.com", "Trò chơi pixel trên trình duyệt Nitrome"),
        ("kongregate.com", "Cổng trò chơi trực tuyến Kongregate"),
        ("newgrounds.com", "Cổng trò chơi và hoạt hình độc lập"),
        ("armorgames.com", "Cổng trò chơi trình duyệt Armor Games"),
        ("playhop.com", "Cổng trò chơi HTML5 Playhop"),
        ("coolmathgames.com", "Trò chơi giải đố và logic Coolmath Games"),
        ("supercell.com", "Hãng trò chơi di động Supercell"),
        ("nintendo.com", "Trang chủ trò chơi Nintendo"),
        ("playstation.com", "Trang chủ hệ sinh thái PlayStation"),
        ("xbox.com", "Trang chủ hệ sinh thái Xbox"),
    ]
    for domain, desc in games_items:
        entries.append(DomainSeedEntry(domain=domain, category="games", description=desc))

    # 5. INAPPROPRIATE (40 tên miền mô phỏng trung tính — TUYỆT ĐỐI KHÔNG dùng miền NSFW thật)
    for idx in range(1, 11):
        entries.append(
            DomainSeedEntry(
                domain=f"blocked-sim-{idx:02d}.example",
                category="inappropriate",
                description=f"Tên miền mô phỏng cần chặn #{idx:02d} (an toàn cho kiểm thử M3/F2)",
            )
        )
    for idx in range(1, 31):
        entries.append(
            DomainSeedEntry(
                domain=f"unsafe-test-{idx:02d}.test",
                category="inappropriate",
                description=f"Tên miền kiểm thử nhóm không phù hợp lứa tuổi #{idx:02d} (trung tính)",
            )
        )

    # 6. UNCATEGORIZED (35 tên miền tin tức, tiện ích, hạ tầng & kiểm thử trung tính)
    uncategorized_items: list[tuple[str, str]] = [
        ("vnexpress.net", "Báo điện tử VnExpress"),
        ("tuoitre.vn", "Báo Tuổi Trẻ"),
        ("thanhnien.vn", "Báo Thanh Niên"),
        ("dantri.com.vn", "Báo điện tử Dân trí"),
        ("vietnamnet.vn", "Báo điện tử VietNamNet"),
        ("bbc.com", "Hãng tin quốc tế BBC"),
        ("cnn.com", "Hãng tin quốc tế CNN"),
        ("reuters.com", "Hãng thông tấn Reuters"),
        ("google.com", "Công cụ tìm kiếm Google (áp dụng SafeSearch)"),
        ("bing.com", "Công cụ tìm kiếm Bing (áp dụng SafeSearch)"),
        ("duckduckgo.com", "Công cụ tìm kiếm DuckDuckGo (áp dụng SafeSearch)"),
        ("yahoo.com", "Cổng thông tin Yahoo"),
        ("weather.com", "Dự báo thời tiết The Weather Channel"),
        ("accuweather.com", "Dự báo thời tiết AccuWeather"),
        ("timeanddate.com", "Tra cứu múi giờ và lịch"),
        ("xe.com", "Tra cứu tỷ giá tiền tệ"),
        ("github.com", "Lưu trữ mã nguồn GitHub"),
        ("gitlab.com", "Lưu trữ mã nguồn GitLab"),
        ("stackoverflow.com", "Diễn đàn hỏi đáp lập trình Stack Overflow"),
        ("mozilla.org", "Tổ chức trình duyệt Mozilla"),
        ("microsoft.com", "Trang chủ Microsoft"),
        ("apple.com", "Trang chủ Apple"),
        ("ubuntu.com", "Hệ điều hành mã nguồn mở Ubuntu"),
        ("cloudflare.com", "Hạ tầng mạng Cloudflare"),
        ("example.com", "Tên miền mẫu chuẩn RFC 2606"),
        ("example.org", "Tên miền mẫu chuẩn RFC 2606"),
        ("example.net", "Tên miền mẫu chuẩn RFC 2606"),
        ("dns.google", "Điểm cuối DoH Google Public DNS (kiểm thử M3)"),
        ("cloudflare-dns.com", "Điểm cuối DoH Cloudflare DNS (kiểm thử M3)"),
        ("dns.quad9.net", "Điểm cuối DoH Quad9 DNS (kiểm thử M3)"),
        ("opendns.com", "Dịch vụ DNS OpenDNS / điểm cuối DoH"),
        ("neutral-site-01.example", "Tên miền trung tính kiểm thử #01"),
        ("neutral-site-02.example", "Tên miền trung tính kiểm thử #02"),
        ("neutral-site-03.example", "Tên miền trung tính kiểm thử #03"),
        ("neutral-site-04.example", "Tên miền trung tính kiểm thử #04"),
    ]
    for domain, desc in uncategorized_items:
        entries.append(DomainSeedEntry(domain=domain, category="uncategorized", description=desc))

    return entries


SAFE_DOMAIN_CATALOG: tuple[DomainSeedEntry, ...] = tuple(_build_seed_catalog())


def seed_domain_catalog(db: Session) -> int:
    """Nạp idempotent danh mục >= 200 tên miền an toàn vào bảng `domain_catalog`.

    Trả về số bản ghi mới được thêm vào.
    """
    existing = set(db.scalars(select(DomainCatalog.domain)).all())
    inserted = 0
    for entry in SAFE_DOMAIN_CATALOG:
        if entry.domain in existing:
            continue
        db.add(
            DomainCatalog(
                domain=entry.domain,
                category=entry.category,
                is_permanent_allow=entry.is_permanent_allow,
                description=entry.description,
            )
        )
        inserted += 1
    if inserted:
        db.commit()
    return inserted
