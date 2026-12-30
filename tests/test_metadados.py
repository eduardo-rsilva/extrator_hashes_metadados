# -*- coding: utf-8 -*-
"""Testes unitários de detecção de extensão e extração de metadados em forense/metadados.py."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, PropertyMock, patch
import zipfile

import tests  # noqa: F401 - garante src/ em sys.path
from extrator.forense.metadados import obter_metadados_avancados


def _criar_docx_minimo(destino: Path, autor: str = "Perito Teste", titulo: str = "Laudo 01") -> None:
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator>{autor}</dc:creator>"
        f"<dc:title>{titulo}</dc:title>"
        "</cp:coreProperties>"
    )
    with zipfile.ZipFile(destino, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", b"<w:document/>")
        zf.writestr("docProps/core.xml", core_xml.encode("utf-8"))


class TestExtensaoOriginalMetadados(unittest.TestCase):
    """Valida detecção da extensão original sem truncamento DOS 8.3 e tratamento de arquivos sem extensão."""

    def test_docx_com_caminho_curto_8dot3_nao_gera_falso_positivo_nem_cai_em_ole(self):
        """Simula .docx truncado para ~1.DOC pelo 8.3 e garante ausência de falso alerta e leitura XML correta."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_real = Path(tmp) / "Relatorio_Pericial_2026.docx"
            _criar_docx_minimo(arq_real, autor="Eduardo Silva", titulo="Exame Forense")

            # Simula um volume Windows com nomes 8.3 ativos truncando .docx -> .DOC
            arq_curto_simulado = Path(tmp) / "RELATO~1.DOC"
            arq_curto_simulado.write_bytes(arq_real.read_bytes())

            for mime in (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "application/zip",
                "application/octet-stream",
            ):
                with self.subTest(mime=mime):
                    with patch(
                        "extrator.forense.metadados.obter_caminho_curto_dos",
                        return_value=str(arq_curto_simulado),
                    ):
                        extras, ext_falsa, _ = obter_metadados_avancados(
                            str(arq_real),
                            extrair_raw=False,
                            mime_pre_calculado=mime,
                        )

                    relatorio = "\n".join(extras)
                    self.assertIsNone(ext_falsa)
                    self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)
                    self.assertIn("Autor (Office): Eduardo Silva", relatorio)
                    self.assertIn("Título Interno (Office): Exame Forense", relatorio)

    def test_jpeg_com_caminho_curto_8dot3_jpe_nao_dispara_alerta_falso(self):
        """Simula .jpeg truncado para ~1.JPE pelo 8.3 e confirma que não dispara falso alerta de adulteração."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_real = Path(tmp) / "Evidencia_Foto_01.jpeg"
            arq_real.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 16)
            arq_curto_simulado = Path(tmp) / "EVIDEN~1.JPE"
            arq_curto_simulado.write_bytes(arq_real.read_bytes())

            with (
                patch(
                    "extrator.forense.metadados.obter_caminho_curto_dos",
                    return_value=str(arq_curto_simulado),
                ),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                patch("extrator.forense.metadados.HAS_PIL", False),
            ):
                extras, ext_falsa, _ = obter_metadados_avancados(
                    str(arq_real),
                    extrair_raw=False,
                    mime_pre_calculado="image/jpeg",
                )

            relatorio = "\n".join(extras)
            self.assertIsNone(ext_falsa)
            self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)

    def test_arquivo_sem_extensao_em_pasta_com_ponto_nao_confunde_pasta_como_extensao(self):
        """Garante que arquivo sem extensão dentro de pasta com ponto (caso.2026) exibe '(sem extensão)' no alerta."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "caso.2026"
            pasta.mkdir(parents=True, exist_ok=True)
            arq = pasta / "evidencia_sem_extensao"
            arq.write_bytes(b"%PDF-1.7\n")

            with patch("extrator.forense.metadados.HAS_PYPDF", False):
                extras, ext_falsa, _ = obter_metadados_avancados(
                    str(arq),
                    extrair_raw=False,
                    mime_pre_calculado="application/pdf",
                    cabecalho_hex_pre_calculado="25 50 44 46 2D 31 2E 37 (Hex)",
                )

            relatorio = "\n".join(extras)
            self.assertEqual(ext_falsa, "PDF")
            self.assertIn("Extensão Apresentada: (sem extensão)", relatorio)
            self.assertNotIn("caso.2026", relatorio)

    def test_docx_real_em_disco_sem_mock_de_caminho_curto(self):
        """Valida ponta a ponta um .docx real em subpasta acentuada usando o obter_caminho_curto_dos real do SO."""
        with tempfile.TemporaryDirectory() as tmp:
            pasta = Path(tmp) / "Pasta_Acentuação_Perícia"
            pasta.mkdir(parents=True, exist_ok=True)
            arq_real = pasta / "Laudo_Técnico_Completo.docx"
            _criar_docx_minimo(arq_real, autor="Perito Criminal", titulo="Relatório Final")

            extras, ext_falsa, _ = obter_metadados_avancados(
                str(arq_real),
                extrair_raw=False,
                mime_pre_calculado="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            )

            relatorio = "\n".join(extras)
            self.assertIsNone(ext_falsa)
            self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", relatorio)
            self.assertIn("Autor (Office): Perito Criminal", relatorio)
            self.assertIn("Título Interno (Office): Relatório Final", relatorio)


class TestFechamentoHandlesMetadados(unittest.TestCase):
    """Garante liberação determinística de handles/mmap em pefile, extract_msg e OpenCV mesmo sob exceção."""

    def test_pefile_close_chamado_em_sucesso_e_em_excecao(self):
        """Verifica que pe.close() é invocado tanto na leitura normal quanto quando ocorre falha nos metadados PE."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_exe = Path(tmp) / "teste.exe"
            arq_exe.write_bytes(b"MZ" + b"\x00" * 64)

            # 1) Caminho de sucesso
            fake_pe_ok = MagicMock()
            fake_pe_ok.FILE_HEADER.TimeDateStamp = 1700000000
            dir_sec = MagicMock(VirtualAddress=0, Size=0)
            fake_pe_ok.OPTIONAL_HEADER.DATA_DIRECTORY = {4: dir_sec}
            fake_pe_ok.FileInfo = []

            fake_pefile_mod = MagicMock()
            fake_pefile_mod.PE.return_value = fake_pe_ok
            fake_pefile_mod.DIRECTORY_ENTRY = {"IMAGE_DIRECTORY_ENTRY_SECURITY": 4}

            with (
                patch("extrator.forense.metadados.HAS_PEFILE", True),
                patch("extrator.forense.metadados.pefile", fake_pefile_mod),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_exe),
                    extrair_raw=False,
                    mime_pre_calculado="application/x-dosexec",
                )
            self.assertIn("Data de Compilação (TimeDateStamp):", "\n".join(extras))
            fake_pe_ok.close.assert_called_once()

            # 2) Caminho de exceção durante leitura do PE
            fake_pe_err = MagicMock()
            fake_pe_err.FILE_HEADER.TimeDateStamp = "invalido"
            fake_pefile_mod.PE.return_value = fake_pe_err

            with (
                patch("extrator.forense.metadados.HAS_PEFILE", True),
                patch("extrator.forense.metadados.pefile", fake_pefile_mod),
            ):
                obter_metadados_avancados(
                    str(arq_exe),
                    extrair_raw=False,
                    mime_pre_calculado="application/x-dosexec",
                )
            fake_pe_err.close.assert_called_once()

    def test_extract_msg_close_chamado_mesmo_quando_leitura_lanca_excecao(self):
        """Verifica que msg.close() é chamado no finally mesmo quando a leitura de um .msg corrompido lança erro."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_msg = Path(tmp) / "email.msg"
            arq_msg.write_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 32)

            fake_msg = MagicMock()
            type(fake_msg).sender = PropertyMock(side_effect=RuntimeError("msg corrompido"))
            fake_extract_msg = MagicMock()
            fake_extract_msg.Message.return_value = fake_msg

            with (
                patch("extrator.forense.metadados.HAS_EXTRACT_MSG", True),
                patch("extrator.forense.metadados.extract_msg", fake_extract_msg),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_msg),
                    extrair_raw=False,
                    mime_pre_calculado="application/octet-stream",
                )

            self.assertIn("Erro ao ler metadados do Outlook (.msg)", "\n".join(extras))
            fake_msg.close.assert_called_once()

    def test_cv2_release_chamado_mesmo_quando_get_lanca_excecao(self):
        """Verifica que cap.release() é chamado no finally mesmo quando OpenCV falha ao ler propriedades do vídeo."""
        with tempfile.TemporaryDirectory() as tmp:
            arq_vid = Path(tmp) / "video.mp4"
            arq_vid.write_bytes(b"\x00" * 32)

            fake_cap = MagicMock()
            fake_cap.isOpened.return_value = True
            fake_cap.get.side_effect = RuntimeError("falha opencv")
            fake_cv2 = MagicMock()
            fake_cv2.VideoCapture.return_value = fake_cap

            with (
                patch("extrator.forense.metadados.HAS_PYMEDIAINFO", False),
                patch("extrator.forense.metadados.HAS_CV2", True),
                patch("extrator.forense.metadados.cv2", fake_cv2),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq_vid),
                    extrair_raw=False,
                    mime_pre_calculado="video/mp4",
                )

            self.assertIn("Erro ao processar estrutura do vídeo com OpenCV", "\n".join(extras))
            fake_cap.release.assert_called_once()


class TestResilienciaParsersMetadados(unittest.TestCase):
    """Valida resiliência dos parsers de imagem/vídeo contra valores atípicos de DPI, duração zero e canais compostos."""

    def test_exiftool_dpi_float_ou_undef_nao_aborta_extracao_de_gps_e_camera(self):
        """Garante que DPI em string float ('72.0') ou 'undef' não gera ValueError nem descarta GPS e câmera."""
        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "foto.jpg"
            arq.write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 16)

            for dpi_x, dpi_y, esperado_dpi in (
                ("72.0", "72.0", "DPI: 72x72"),
                ("undef", "undef", "DPI: Não especificado (Padrão: 96x96)"),
            ):
                with self.subTest(dpi_x=dpi_x):
                    meta_fake = {
                        "File:ImageWidth": 1920,
                        "File:ImageHeight": 1080,
                        "File:FileType": "JPEG",
                        "EXIF:XResolution": dpi_x,
                        "EXIF:YResolution": dpi_y,
                        "IFD0:Make": "Canon",
                        "IFD0:Model": "EOS R6",
                        "Composite:GPSLatitude": "-23.550520",
                        "Composite:GPSLongitude": "-46.633308",
                    }
                    with (
                        patch("extrator.forense.metadados.obter_caminho_exiftool", return_value="exiftool.exe"),
                        patch("extrator.forense.metadados._executar_exiftool", return_value=meta_fake),
                    ):
                        extras, _, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado="image/jpeg",
                        )

                    relatorio = "\n".join(extras)
                    self.assertIn(esperado_dpi, relatorio)
                    self.assertIn("Canon EOS R6", relatorio)
                    self.assertIn("-23.550520, -46.633308", relatorio)

    def test_mediainfo_duracao_zero_e_canais_compostos_nao_quebram_leitura_de_video(self):
        """Simula duration='0' (string truthy) e channels='6 / 2' no MediaInfo sem ZeroDivisionError ou ValueError."""
        with tempfile.TemporaryDirectory() as tmp:
            arq = Path(tmp) / "video.mp4"
            arq.write_bytes(b"\x00" * 32)

            video_track = MagicMock(
                track_type="Video",
                width=1280,
                height=720,
                display_aspect_ratio="16:9",
                pixel_aspect_ratio="1.0",
                stored_width=1280,
                stored_height=720,
                frame_rate="30.000",
                frame_rate_nominal=None,
                minimum_frame_rate=None,
                maximum_frame_rate=None,
                frame_count="120",
                duration="0",
                format="AVC",
                color_space=None,
                chroma_subsampling=None,
                scan_type=None,
                track_id=1,
            )
            audio_track = MagicMock(
                track_type="Audio",
                format="AC-3",
                channels="6 / 2",
                sampling_rate=48000,
                bit_rate=384000,
                track_id=2,
            )
            fake_media_info = MagicMock(tracks=[video_track, audio_track])
            fake_mi_cls = MagicMock()
            fake_mi_cls.parse.return_value = fake_media_info

            with (
                patch("extrator.forense.metadados.HAS_PYMEDIAINFO", True),
                patch("extrator.forense.metadados.MediaInfo", fake_mi_cls),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
            ):
                extras, _, _ = obter_metadados_avancados(
                    str(arq),
                    extrair_raw=False,
                    mime_pre_calculado="video/mp4",
                )

            relatorio = "\n".join(extras)
            self.assertNotIn("Erro ao processar estrutura do vídeo com MediaInfo", relatorio)
            self.assertIn("Formato do Codec de Vídeo: AVC", relatorio)
            self.assertIn("Canais de Áudio: 6 / 2 canais", relatorio)
            self.assertIn("Sample Rate: 48000Hz", relatorio)

    def test_extrai_coordenadas_gpx_wpt_trkpt_rtept_e_kml_com_deduplicacao(self):
        """Valida extração de coordenadas GPS em arquivos GPX (wpt/trkpt/rtept) e KML (coordinates) sem duplicatas."""
        gpx_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<gpx version="1.1" creator="Teste" xmlns="http://www.topografix.com/GPX/1/1">'
            '  <wpt lat="-23.550520" lon="-46.633308"><name>Ponto 1</name></wpt>'
            '  <trk><trkseg>'
            '    <trkpt lat="-23.550520" lon="-46.633308"></trkpt>'
            '    <trkpt lat="-23.561414" lon="-46.655881"></trkpt>'
            '    <trkpt lat="invalido" lon="-46.0"></trkpt>'
            '  </trkseg></trk>'
            '  <rte><rtept lat="-22.906847" lon="-43.172896"></rtept></rte>'
            '</gpx>'
        )
        kml_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<kml xmlns="http://www.opengis.net/kml/2.2"><Document><Placemark><Point>'
            '  <coordinates>-46.633308,-23.550520,0 -46.633308,-23.550520,0</coordinates>'
            '</Point></Placemark></Document></kml>'
        )

        with tempfile.TemporaryDirectory() as tmp:
            arq_gpx = Path(tmp) / "trilha.gpx"
            arq_gpx.write_text(gpx_xml, encoding="utf-8")

            extras_gpx, _, _ = obter_metadados_avancados(
                str(arq_gpx),
                extrair_raw=True,
                mime_pre_calculado="application/gpx+xml",
            )
            rel_gpx = "\n".join(extras_gpx)
            self.assertIn("📍 GPS (Latitude, Longitude): -23.550520, -46.633308", rel_gpx)
            self.assertIn("📍 GPS (Latitude, Longitude): -23.561414, -46.655881", rel_gpx)
            self.assertIn("📍 GPS (Latitude, Longitude): -22.906847, -43.172896", rel_gpx)
            self.assertIn("Total exato de vértices/pontos únicos mapeados: 3", rel_gpx)
            self.assertIn("Total de coordenadas únicas extraídas: 3", rel_gpx)

            arq_kml = Path(tmp) / "ponto.kml"
            arq_kml.write_text(kml_xml, encoding="utf-8")
            extras_kml, _, _ = obter_metadados_avancados(
                str(arq_kml),
                extrair_raw=False,
                mime_pre_calculado="application/vnd.google-earth.kml+xml",
            )
            rel_kml = "\n".join(extras_kml)
            self.assertIn("📍 GPS (Latitude, Longitude): -23.550520, -46.633308", rel_kml)
            self.assertIn("Total exato de vértices/pontos únicos mapeados: 1", rel_kml)


class TestConteineresMascaradosEHeuristicaLavagem(unittest.TestCase):
    """Valida inspeção profunda de contêineres ZIP/OLE mascarados e heurística de lavagem de metadados."""

    def test_inspecao_profunda_conteiner_zip_identifica_docx_xlsx_pptx_e_apk_mascarados(self):
        """Renomeia contêineres ZIP (.docx/.xlsx/.pptx/.apk) para .jpg e valida diagnóstico interno e extensao_falsa_detectada."""
        casos = [
            ("word/document.xml", "DOCX"),
            ("xl/workbook.xml", "XLSX"),
            ("ppt/presentation.xml", "PPTX"),
            ("AndroidManifest.xml", "APK"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for entrada_zip, formato_esperado in casos:
                with self.subTest(formato=formato_esperado):
                    arq = Path(tmp) / f"disfarcado_{formato_esperado.lower()}.jpg"
                    with zipfile.ZipFile(arq, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        zf.writestr(entrada_zip, b"<xml/>")

                    with patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None):
                        extras, extensao_falsa, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado="application/zip",
                            cabecalho_hex_pre_calculado="50 4B 03 04",
                        )

                    relatorio = "\n".join(extras)
                    self.assertIn("POSSÍVEL ADULTERAÇÃO DE EXTENSÃO DETECTADA", relatorio)
                    self.assertIn(
                        f"O contêiner ZIP foi identificado compatível com o formato .{formato_esperado}.",
                        relatorio,
                    )
                    self.assertEqual(extensao_falsa, formato_esperado)

    def test_inspecao_profunda_conteiner_ole_identifica_xls_e_ppt_mascarados(self):
        """Simula arquivos OLE Legado (.xls e .ppt) renomeados para .jpg e valida diagnóstico interno e resumo."""
        casos = [
            ("Workbook", "XLS"),
            ("PowerPoint Document", "PPT"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for stream_ole, formato_esperado in casos:
                with self.subTest(formato=formato_esperado):
                    arq = Path(tmp) / f"planilha_ou_slide_{formato_esperado.lower()}.jpg"
                    arq.write_bytes(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 64)

                    fake_ole_ctx = MagicMock()
                    fake_ole_ctx.__enter__.return_value.exists.side_effect = lambda nome, alvo=stream_ole: nome == alvo
                    fake_ole_mod = MagicMock()
                    fake_ole_mod.isOleFile.return_value = True
                    fake_ole_mod.OleFileIO.return_value = fake_ole_ctx

                    with (
                        patch("extrator.forense.metadados.HAS_OLEFILE", True),
                        patch("extrator.forense.metadados.olefile", fake_ole_mod, create=True),
                        patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                    ):
                        extras, extensao_falsa, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado="application/msword",
                            cabecalho_hex_pre_calculado="D0 CF 11 E0",
                        )

                    relatorio = "\n".join(extras)
                    self.assertIn(
                        f"O arquivo OLE Legado foi identificado compatível com o formato .{formato_esperado}.",
                        relatorio,
                    )
                    self.assertEqual(extensao_falsa, formato_esperado)

    def test_heuristica_lavagem_metadados_detecta_whatsapp_e_telegram_sem_falso_positivo(self):
        """Valida detecção de padrões WhatsApp (whatsapp/aud-/ptt-) e Telegram, e ausência de alerta em nome comum."""
        casos = [
            ("IMG-20260101-WhatsApp.jpg", "image/jpeg", "WhatsApp", "whatsapp"),
            ("AUD-20260101-WA0001.opus", "audio/ogg", "WhatsApp", "aud-"),
            ("PTT-20260101-WA0002.ogg", "audio/ogg", "WhatsApp", "ptt-"),
            ("photo_2026_telegram.jpg", "image/jpeg", "Telegram", "telegram"),
            ("DSC_0042.jpg", "image/jpeg", None, None),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for nome_arq, mime_arq, plataforma_esp, padrao_esp in casos:
                with self.subTest(arquivo=nome_arq):
                    arq = Path(tmp) / nome_arq
                    arq.write_bytes(b"dados_teste")

                    with (
                        patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                        patch("extrator.forense.metadados.HAS_PIL", False),
                        patch("extrator.forense.metadados.HAS_TINYTAG", False),
                        patch("extrator.forense.metadados.HAS_PYMEDIAINFO", False),
                    ):
                        extras, _, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado=mime_arq,
                        )

                    relatorio = "\n".join(extras)
                    if plataforma_esp:
                        self.assertIn(
                            f"Padrão de nomenclatura do {plataforma_esp} detectado no título: '{padrao_esp}'",
                            relatorio,
                        )
                        self.assertIn("Metadata Stripping", relatorio)
                    else:
                        self.assertNotIn("Metadata Stripping", relatorio)

    def test_mime_map_elimina_falsos_positivos_ole_rar_gz_rtf_flac_opus_m4a_wmv_raw_e_vazio(self):
        """Valida ausência de falso alerta via libmagic real (magic bytes) e OLE, mantendo alerta em .msg disfarçado."""
        from extrator.caminhos import BASE_DIR

        tem_magic_real = (BASE_DIR / "magic" / "magic.mgc").is_file()

        casos_magic_reais = [
            ("arquivo.rar", b"Rar!\x1a\x07\x01\x00" + b"\x00" * 16, "application/vnd.rar"),
            ("backup.gz", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00", "application/gzip"),
            ("texto.rtf", b"{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Times New Roman;}} Ola!}", "text/rtf"),
            ("musica.flac", b"fLaC\x00\x00\x00\x22" + b"\x00" * 34, "audio/flac"),
            ("audio_wa.opus", b"OggS\x00\x02" + b"\x00" * 22 + b"OpusHead\x01\x01\x38\x01\x80\xbb\x00\x00\x00\x00\x00", "audio/ogg"),
            ("voz.m4a", b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00M4A isom", "audio/x-m4a"),
            ("video.wmv", b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c" + b"\x00" * 32, "video/x-ms-asf"),
            ("foto_raw.dng", b"II*\x00\x08\x00\x00\x00\x00\x00\x00\x00", "image/tiff"),
            ("vazio.txt", b"", "application/x-empty"),
        ]
        casos_ole_pre = [
            ("documento.doc", "application/x-ole-storage"),
            ("email.msg", "application/x-ole-storage"),
            ("email2.msg", "application/vnd.ms-outlook"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Cabeçalhos binários reais lidos diretamente pelo libmagic nativo (sem mime_pre_calculado)
            for nome_arq, bytes_reais, mime_fallback in casos_magic_reais:
                with self.subTest(arquivo=nome_arq, magic_real=tem_magic_real):
                    arq = Path(tmp) / nome_arq
                    arq.write_bytes(bytes_reais)
                    with (
                        patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                        patch("extrator.forense.metadados.HAS_PIL", False),
                        patch("extrator.forense.metadados.HAS_TINYTAG", False),
                        patch("extrator.forense.metadados.HAS_PYMEDIAINFO", False),
                        patch("extrator.forense.metadados.HAS_CV2", False),
                    ):
                        extras, ext_falsa, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado=None if tem_magic_real else mime_fallback,
                        )
                    self.assertIsNone(ext_falsa)
                    self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", "\n".join(extras))

            # 2) Contêineres OLE legítimos (.doc/.msg) quando libmagic retorna x-ole-storage ou vnd.ms-outlook
            for nome_arq, mime_arq in casos_ole_pre:
                with self.subTest(arquivo=nome_arq, mime=mime_arq):
                    arq = Path(tmp) / nome_arq
                    arq.write_bytes(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 64)
                    with (
                        patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
                        patch("extrator.forense.metadados.HAS_OLEFILE", False),
                        patch("extrator.forense.metadados.HAS_EXTRACT_MSG", False),
                    ):
                        extras, ext_falsa, _ = obter_metadados_avancados(
                            str(arq),
                            extrair_raw=False,
                            mime_pre_calculado=mime_arq,
                        )
                    self.assertIsNone(ext_falsa)
                    self.assertNotIn("ADULTERAÇÃO DE EXTENSÃO", "\n".join(extras))

            # 3) Confirma que um .msg (OLE) disfarçado de .jpg ainda dispara alerta com diagnóstico .MSG
            arq_msg_falso = Path(tmp) / "disfarce_ole.jpg"
            arq_msg_falso.write_bytes(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 64)
            fake_ole_ctx = MagicMock()
            fake_ole_ctx.__enter__.return_value.exists.side_effect = (
                lambda nome: nome == "__properties_version1.0"
            )
            fake_ole_mod = MagicMock()
            fake_ole_mod.isOleFile.return_value = True
            fake_ole_mod.OleFileIO.return_value = fake_ole_ctx

            with (
                patch("extrator.forense.metadados.HAS_OLEFILE", True),
                patch("extrator.forense.metadados.olefile", fake_ole_mod, create=True),
                patch("extrator.forense.metadados.HAS_EXTRACT_MSG", False),
                patch("extrator.forense.metadados.obter_caminho_exiftool", return_value=None),
            ):
                extras_falso, ext_falsa_msg, _ = obter_metadados_avancados(
                    str(arq_msg_falso),
                    extrair_raw=False,
                    mime_pre_calculado="application/x-ole-storage",
                    cabecalho_hex_pre_calculado="D0 CF 11 E0",
                )
            self.assertEqual(ext_falsa_msg, "MSG")
            self.assertIn("compatível com o formato .MSG", "\n".join(extras_falso))


if __name__ == "__main__":
    unittest.main()
