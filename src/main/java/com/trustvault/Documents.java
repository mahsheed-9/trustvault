package com.trustvault;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.rendering.PDFRenderer;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Server-side preview generation. Original bytes are served by the download route.
 */
public final class Documents {
    public static final int MAX_FILE = 10 * 1024 * 1024;
    public static final int MAX_TEXT = 512 * 1024;
    public static final int MAX_PAGES = 150;
    public static final int MAX_EDGE = 1400;
    public static final long MAX_IMAGE_PIXELS = 16_000_000L;
    public static final int TEXT_LINES_PER_PAGE = 42;
    private static final int TEXT_WRAP_WIDTH = 78;
    private static final Set<String> IMAGE_FORMATS = Set.of("png", "jpeg", "jpg");

    private Documents() {}

    public record Classification(String kind, int pages) {}

    public static Classification classify(String name, byte[] data) {
        if (data == null || data.length == 0 || data.length > MAX_FILE) {
            throw new IllegalArgumentException("Choose a nonempty file up to 10 MB.");
        }
        String suffix = extension(name);
        if (".txt".equals(suffix)) {
            if (data.length > MAX_TEXT) {
                throw new IllegalArgumentException("Text files are limited to 512 KB.");
            }
            List<String> lines = textLines(data);
            int pages = (lines.size() + TEXT_LINES_PER_PAGE - 1) / TEXT_LINES_PER_PAGE;
            if (pages > MAX_PAGES) {
                throw new IllegalArgumentException("Text previews are limited to 150 pages.");
            }
            return new Classification("text", pages);
        }
        if (".png".equals(suffix) || ".jpg".equals(suffix) || ".jpeg".equals(suffix)) {
            validateImage(data);
            return new Classification("image", 1);
        }
        if (".pdf".equals(suffix)) {
            int count = pdfPages(data);
            if (count < 1 || count > MAX_PAGES) {
                throw new IllegalArgumentException("PDFs are limited to 150 pages.");
            }
            return new Classification("pdf", count);
        }
        throw new IllegalArgumentException("Choose a PDF, UTF-8 TXT, PNG or JPEG file.");
    }

    public static byte[] preview(String kind, byte[] data, int page) throws IOException {
        return switch (kind) {
            case "pdf" -> previewPdf(data, page);
            case "text" -> previewText(data, page);
            case "image" -> previewImage(data);
            default -> throw new IllegalArgumentException("Unsupported document kind: " + kind);
        };
    }

    public static List<String> textLines(byte[] data) {
        String text = decodeUtf8Strict(data);
        if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
            text = text.substring(1);
        }
        String[] rawLines = text.split("\\r?\\n|\\r", -1);
        List<String> wrapped = new ArrayList<>();
        if (rawLines.length == 0) {
            wrapped.add("");
            return wrapped;
        }
        for (String raw : rawLines) {
            String expanded = expandTabs(raw, 4);
            if (expanded.isEmpty()) {
                wrapped.add("");
            } else {
                wrapped.addAll(wrapLine(expanded, TEXT_WRAP_WIDTH));
            }
        }
        if (wrapped.isEmpty()) {
            wrapped.add("");
        }
        return wrapped;
    }

    private static String decodeUtf8Strict(byte[] data) {
        try {
            CharBuffer cb = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(data));
            return cb.toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Text files must use UTF-8.", e);
        }
    }

    private static String expandTabs(String line, int tabSize) {
        StringBuilder sb = new StringBuilder(line.length());
        int col = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\t') {
                int spaces = tabSize - (col % tabSize);
                sb.append(" ".repeat(spaces));
                col += spaces;
            } else {
                sb.append(c);
                col++;
            }
        }
        return sb.toString();
    }

    private static List<String> wrapLine(String line, int width) {
        List<String> parts = new ArrayList<>();
        int start = 0;
        while (start < line.length()) {
            int end = Math.min(start + width, line.length());
            if (end < line.length()) {
                int space = line.lastIndexOf(' ', end);
                if (space > start) {
                    end = space + 1;
                }
            }
            parts.add(line.substring(start, end));
            start = end;
        }
        return parts;
    }

    private static void validateImage(byte[] data) {
        try (ImageInputStream iis = ImageIO.createImageInputStream(new ByteArrayInputStream(data))) {
            if (iis == null) {
                throw new IllegalArgumentException("Choose a valid PNG or JPEG image.");
            }
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) {
                throw new IllegalArgumentException("Choose a valid PNG or JPEG image.");
            }
            ImageReader reader = readers.next();
            try {
                String format = reader.getFormatName().toLowerCase(Locale.ROOT);
                if (!IMAGE_FORMATS.contains(format)) {
                    throw new IllegalArgumentException("Choose a valid PNG or JPEG image.");
                }
                reader.setInput(iis, true, true);
                int width = reader.getWidth(0);
                int height = reader.getHeight(0);
                if ((long) width * (long) height > MAX_IMAGE_PIXELS) {
                    throw new IllegalArgumentException("Images are limited to 16 megapixels.");
                }
                BufferedImage img = reader.read(0);
                if (img == null) {
                    throw new IllegalArgumentException("Choose a valid PNG or JPEG image.");
                }
            } finally {
                reader.dispose();
            }
        } catch (IOException | RuntimeException e) {
            if (e instanceof IllegalArgumentException iae) {
                throw iae;
            }
            throw new IllegalArgumentException("Choose a valid PNG or JPEG image.", e);
        }
    }

    private static int pdfPages(byte[] data) {
        try (PDDocument doc = Loader.loadPDF(data)) {
            if (doc.isEncrypted()) {
                throw new IllegalArgumentException("Choose a readable PDF without a password.");
            }
            return doc.getNumberOfPages();
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Choose a readable PDF without a password.", e);
        }
    }

    private static byte[] previewText(byte[] data, int page) throws IOException {
        List<String> all = textLines(data);
        int first = (page - 1) * TEXT_LINES_PER_PAGE;
        int end = Math.min(first + TEXT_LINES_PER_PAGE, all.size());
        List<String> lines = first < all.size() ? all.subList(first, end) : List.of();

        int width = 1240;
        int height = Math.max(180, 64 + 28 * lines.size());
        BufferedImage canvas = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = canvas.createGraphics();
        try {
            g.setColor(Color.WHITE);
            g.fillRect(0, 0, width, height);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(new Color(0x18, 0x2b, 0x32));
            g.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 18));
            for (int i = 0; i < lines.size(); i++) {
                g.drawString(lines.get(i), 30, 44 + 28 * i);
            }
        } finally {
            g.dispose();
        }
        return encodePng(canvas);
    }

    private static byte[] previewImage(byte[] data) throws IOException {
        BufferedImage source = ImageIO.read(new ByteArrayInputStream(data));
        if (source == null) {
            throw new IllegalArgumentException("Choose a valid PNG or JPEG image.");
        }
        int srcW = source.getWidth();
        int srcH = source.getHeight();
        double scale = Math.min(1.0, (double) MAX_EDGE / Math.max(srcW, srcH));
        int dstW = Math.max(1, (int) Math.round(srcW * scale));
        int dstH = Math.max(1, (int) Math.round(srcH * scale));

        BufferedImage out = new BufferedImage(dstW, dstH, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = out.createGraphics();
        try {
            g.setColor(Color.WHITE);
            g.fillRect(0, 0, dstW, dstH);
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g.drawImage(source, 0, 0, dstW, dstH, null);
        } finally {
            g.dispose();
        }
        return encodePng(out);
    }

    private static byte[] previewPdf(byte[] data, int page) {
        try (PDDocument doc = Loader.loadPDF(data)) {
            if (doc.isEncrypted()) {
                throw new IllegalArgumentException("This PDF page could not be rendered.");
            }
            PDPage pdfPage = doc.getPage(page - 1);
            PDRectangle box = pdfPage.getCropBox();
            float w = box.getWidth();
            float h = box.getHeight();
            if (Math.min(w, h) <= 0) {
                throw new IllegalArgumentException("This PDF page has invalid dimensions.");
            }
            float scale = Math.min(2.0f, (float) MAX_EDGE / Math.max(w, h));
            PDFRenderer renderer = new PDFRenderer(doc);
            BufferedImage image = renderer.renderImage(page - 1, scale);
            return encodePng(image);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("This PDF page could not be rendered.", e);
        }
    }

    private static byte[] encodePng(BufferedImage image) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (!ImageIO.write(image, "png", out)) {
            throw new IOException("PNG encoder unavailable.");
        }
        return out.toByteArray();
    }

    private static String extension(String name) {
        int dot = name.lastIndexOf('.');
        return dot >= 0 ? name.substring(dot).toLowerCase(Locale.ROOT) : "";
    }
}
