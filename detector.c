#include "detector.h"
#include<math.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
/* TODO: implement the three functions described in detector.h.
 * Hints: count byte frequencies in a size_t[256] table,
 *        H = -sum(p * log2(p)) over bytes with p > 0,
 *        use lstat()/O_NOFOLLOW so symlinks are never followed. */

#define MAX_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
   if(len==0||buf == NULL )return 0.0;
    size_t freq[256] = {0};
    for(size_t i=0;i<len;i++){
        freq[buf[i]]++;
    }
      double entropy = 0.0;

    for (size_t i = 0; i < 256; i++) {

        if (freq[i] == 0){
            continue;
        }
        
        double p = (double)freq[i] / len;

        entropy -= p * log2(p);
    }

    return entropy;

    
}

int looks_encrypted(const char *path, double threshold)
{
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd == -1)
     return -1;
struct stat st;

 if (fstat(fd, &st) == -1) {
    close(fd);
    return -1;
}
 if (!S_ISREG(st.st_mode)) {
    close(fd);
    return -1;
}   
uint8_t *buffer=malloc(MAX_SIZE);
    if(buffer==NULL){
        close(fd);
        return -1;
    }
    size_t total_read = 0;
while (total_read < MAX_SIZE) {

        ssize_t bytes_read = read(
            fd,
            buffer + total_read,
            MAX_SIZE - total_read
        );

        if (bytes_read == -1) {
            free(buffer);
            close(fd);
            return -1;
        }

        if (bytes_read == 0)
            break;

        total_read += bytes_read;
    }
     close(fd);

    if (total_read == 0) {
        free(buffer);
        return 0;
    }

    double entropy = shannon_entropy(buffer, total_read);

    free(buffer);

    return (entropy >= threshold) ? 1 : 0;
 
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
   DIR *dp = opendir(dir);

if (dp == NULL)
    return 0;
if (max == 0 || flagged == NULL) {
        closedir(dp);
        return 0;
    }  
 struct dirent *entry;
 size_t count = 0; 
 while (count < max && (entry = readdir(dp)) != NULL)
    {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        size_t path_len = strlen(dir) + strlen(entry->d_name) + 2;

        char *full_path = malloc(path_len);

        if (full_path == NULL)
            break;

        snprintf(full_path, path_len, "%s/%s",
                 dir, entry->d_name);

        struct stat st;

        if (lstat(full_path, &st) == -1 || !S_ISREG(st.st_mode)) {
            free(full_path);
            continue;
        }

        int result = looks_encrypted(full_path, threshold);

        if (result == 1) {
            flagged[count] = full_path;
            count++;
        }
        else {
            free(full_path);
        }
    }

    closedir(dp);

    return count;
}        

