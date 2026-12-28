#include <stdio.h>
#include <stdlib.h>
#include <math.h>

#define DEFAULT_WINDOW_SIZE 512  // bytes of each chunk
#define DEFAULT_THRESHOLD   6.8f // entropy's threshold

// This function will calculate Shannon's entropy of a given byte count
float entropyOnCounts(const size_t counts[256], size_t size) {
    if (size == 0) {
        return 0.0f;
    }

    float entropy = 0.0f;
    for (size_t i = 0; i < 256; i++) {
        float p = (float)counts[i] / (float)size; 
        if (p > 0.0f) {
            entropy -= p * log2f(p);
        }
    } return entropy;
}

/*  This function processes a given file in fixed-size chunks, detecting offset
    ranges with Shannon entropy higher than threshold and printing a global summary.
*/
void processFileBytes(const char *path, float threshold, int window_size) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "Error opening file\n");
        return;
    }

    unsigned char buffer[window_size];
    size_t total_counts[256] = { 0 };
    size_t total_bytes = 0;
    size_t detections = 0;
    size_t bytes_read;
    float chunk_entropy;
    float global_entropy;

    printf("OFFSET RANGE              ENTROPY\n");
    printf("------------------------------------------------------\n");

    while ((bytes_read = fread(buffer, 1, window_size, fp)) > 0) {
        size_t chunk_counts[256] = { 0 };
        
        for (size_t i = 0; i < bytes_read; i++) {
            chunk_counts[buffer[i]] += 1;
            total_counts[buffer[i]] += 1;
        }

        chunk_entropy = entropyOnCounts(chunk_counts, bytes_read);
        if (chunk_entropy >= threshold) {
            printf("0x%08zX - 0x%08zX   %.4f", total_bytes, total_bytes + bytes_read, chunk_entropy);
            if (chunk_entropy >= 7.5f) {
                printf(" [!]\n");
            } else printf("\n");
            detections += 1;
        }

        total_bytes += bytes_read;
    }

    if (ferror(fp)) {
        perror("Error reading file");
        fclose(fp);
        return;
    }

    global_entropy = entropyOnCounts(total_counts, total_bytes);

    if (detections == 0) {
        printf("No high-entropy zones detected (threshold: %.4f).\n", threshold);
    }
    printf("------------------------------------------------------\n");
    printf("Total size:         %zu bytes\n",    total_bytes);
    printf("Global entropy:     %.4f / 8.0000\n", global_entropy);
    printf("High entropy zones: %zu\n",           detections);

    fclose(fp);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <filename> [threshold] [window_size]\n", argv[0]);
        return 1;
    }

    float threshold = (argc >= 3) ? atof(argv[2]) : DEFAULT_THRESHOLD;
    int window_size = (argc >= 4) ? atoi(argv[3]) : DEFAULT_WINDOW_SIZE;
 
    processFileBytes(argv[1], threshold, window_size);
    
    return 0;
}